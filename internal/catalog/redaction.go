package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
	"github.com/J466Y/WhiteTower/internal/tooling"
)

// The core's redaction of what reports and declarations bring (CORE-11;
// RFC-0002, EP-14; plan P1-16, step 4). An enforcement point redacts what it
// reports, but the core trusts none of it: before it stores anything, it
// normalizes every URL as section 4.10 of the contracts says and applies
// EP-14 again, with the deployment's rules, the setting
// catalog.redaction_rules. An enforcement point without a bundle has no
// rules yet, so the core is the only one to apply them to its first reports.

// settingRedactionRules is the setting that holds the deployment's redaction
// rules (domain model, section 5).
const settingRedactionRules = "catalog.redaction_rules"

// maxRedactionRules bounds each list of the setting.
const maxRedactionRules = 100

// redactionFlag is a flag's name that the setting may hold: letters, digits,
// - and _, not starting with -, as EP-14 matches it without its leading
// dashes, of at most 128 characters.
var redactionFlag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$`)

// errRedactionSetting is the failure of a setting outside its rules: no
// default stands in for it, so that a broken setting never lets a secret
// through.
var errRedactionSetting = errors.New("the setting catalog.redaction_rules must hold url_prefixes, at most 100 distinct http or https URLs, " +
	"normalized and ending with /, and flags, at most 100 distinct names of letters, digits, - and _ that do not start with -, and nothing else")

// redactionRules are the deployment's redaction rules, as one version of the
// setting holds them.
type redactionRules struct {
	tooling.Rules
	version int64
}

// readRedactionRules reads the setting catalog.redaction_rules and checks it
// against its rules. A transaction that writes what it redacts with them
// reads the setting with share: a change of the rules then waits for it, and
// it reads the rules only once a change under way has committed, so that the
// redaction job, which runs after a change, sees everything redacted with the
// rules before it (P1-17, step 5).
func readRedactionRules(ctx context.Context, q *catalogdb.Queries, share bool) (redactionRules, error) {
	var raw []byte
	var version int64
	if share {
		row, err := q.ShareSetting(ctx, settingRedactionRules)
		if err != nil {
			return redactionRules{}, fmt.Errorf("reading the setting %s: %w", settingRedactionRules, err)
		}
		raw, version = row.Value, row.Version
	} else {
		row, err := q.Setting(ctx, settingRedactionRules)
		if err != nil {
			return redactionRules{}, fmt.Errorf("reading the setting %s: %w", settingRedactionRules, err)
		}
		raw, version = row.Value, row.Version
	}
	rules, err := parseRedactionRules(raw)
	if err != nil {
		return redactionRules{}, err
	}
	return redactionRules{Rules: rules, version: version}, nil
}

// parseRedactionRules reads the value of catalog.redaction_rules: an object
// with exactly the members url_prefixes and flags, matched exactly, never
// regardless of case. Each prefix is an http or https URL that its own
// normalization leaves as it is (contracts, section 4.10) and that ends with
// /, so that it names the path segment that follows it; each flag a name as
// redactionFlag says.
func parseRedactionRules(raw []byte) (tooling.Rules, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || len(members) != 2 {
		return tooling.Rules{}, errRedactionSetting
	}
	prefixes, ok := distinctStrings(members["url_prefixes"])
	if !ok {
		return tooling.Rules{}, errRedactionSetting
	}
	for _, p := range prefixes {
		if normalized, err := tooling.NormalizedURL(p, tooling.Rules{}); err != nil || normalized != p || !strings.HasSuffix(p, "/") {
			return tooling.Rules{}, errRedactionSetting
		}
	}
	flags, ok := distinctStrings(members["flags"])
	if !ok || slices.ContainsFunc(flags, func(f string) bool { return !redactionFlag.MatchString(f) }) {
		return tooling.Rules{}, errRedactionSetting
	}
	return tooling.Rules{URLPrefixes: prefixes, Flags: flags}, nil
}

// distinctStrings reads a JSON array of at most maxRedactionRules distinct
// strings; null or any other value is refused.
func distinctStrings(raw json.RawMessage) ([]string, bool) {
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		return nil, false
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || len(list) > maxRedactionRules {
		return nil, false
	}
	seen := map[string]bool{}
	for _, s := range list {
		if seen[s] {
			return nil, false
		}
		seen[s] = true
	}
	return nonNil(list), true
}

// redactServer returns a server's reference as the core stores it, and the
// display form derived from it: a remote server's URL normalized, with the
// path segments that the rules' prefixes name redacted; a local server's
// command line redacted as EP-14 says, with the rules' flags and prefixes,
// written again as canonical JSON; and a connector's reference as it is. The
// display form is the URL, the command line's arguments joined with spaces,
// or the connector's reference: the reported display form is free text,
// which no rule could redact reliably, so the core never stores it (the
// reviewer's decision 5 of 2026-12-02). The reference is valid.
func redactServer(reference string, rules tooling.Rules) (ref, display string, err error) {
	if command, local := stdioCommand(reference); local {
		return tooling.LocalServerReference(command, rules), strings.Join(tooling.RedactCommand(command, rules), " "), nil
	}
	if _, remote := urlHost(reference); remote {
		normalized, err := tooling.NormalizedURL(reference, rules)
		if err != nil {
			return "", "", err
		}
		return normalized, normalized, nil
	}
	return reference, reference, nil
}

// redact returns the report as the core stores it, redacted with the rules
// given: every server's reference and display form as redactServer says, and
// every model's endpoint normalized, with the segments that the rules'
// prefixes name redacted. It also tells whether EP-14's own rules changed a
// reference, which a conforming enforcement point has applied already. It
// refuses a report with a URL that makes no reference, or with a reference
// or an endpoint that redaction makes longer than its limit. The report is
// valid.
func (rep *Report) redact(rules tooling.Rules) (Report, bool, error) {
	out := Report{Agent: rep.Agent, Tools: rep.Tools}
	nonconforming := false
	out.Servers = make([]ReportedServer, len(rep.Servers))
	for i, s := range rep.Servers {
		ref, display, err := redactServer(s.Reference, rules)
		switch {
		case err != nil:
			return Report{}, false, refuse(Invalid, "servers[%d].reference: a URL that makes no reference", i)
		case len(ref) > maxReference:
			return Report{}, false, refuse(Invalid, "servers[%d].reference: longer than %d bytes once redacted", i, maxReference)
		}
		if own, _, err := redactServer(s.Reference, tooling.Rules{}); err == nil && own != s.Reference {
			nonconforming = true
		}
		s.Reference, s.Display = ref, display
		out.Servers[i] = s
	}
	out.Models = make([]ReportedModel, len(rep.Models))
	for i, m := range rep.Models {
		endpoint, err := tooling.NormalizedURL(m.Endpoint, rules)
		switch {
		case err != nil:
			return Report{}, false, refuse(Invalid, "models[%d].endpoint: a URL that makes no reference", i)
		case len(endpoint) > maxReference:
			return Report{}, false, refuse(Invalid, "models[%d].endpoint: longer than %d bytes once redacted", i, maxReference)
		}
		if own, err := tooling.NormalizedURL(m.Endpoint, tooling.Rules{}); err == nil && own != m.Endpoint {
			nonconforming = true
		}
		m.Endpoint = endpoint
		out.Models[i] = m
	}
	return out, nonconforming, nil
}

// redact returns the declaration redacted as a report is: a person may paste
// a secret into it, and what it declares reaches the catalog (the reviewer's
// decision 5 of 2026-12-02). The declaration is valid.
func (d *Declaration) redact(rules tooling.Rules) (Declaration, error) {
	out := d.document()
	out.Servers, out.Models = slices.Clone(out.Servers), slices.Clone(out.Models)
	for i, s := range out.Servers {
		ref, display, err := redactServer(s.Reference, rules)
		switch {
		case err != nil:
			return Declaration{}, refuse(Invalid, "servers[%d].reference: a URL that makes no reference", i)
		case len(ref) > maxReference:
			return Declaration{}, refuse(Invalid, "servers[%d].reference: longer than %d bytes once redacted", i, maxReference)
		}
		out.Servers[i].Reference, out.Servers[i].Display = ref, display
	}
	for i, m := range out.Models {
		endpoint, err := tooling.NormalizedURL(m.Endpoint, rules)
		switch {
		case err != nil:
			return Declaration{}, refuse(Invalid, "models[%d].endpoint: a URL that makes no reference", i)
		case len(endpoint) > maxReference:
			return Declaration{}, refuse(Invalid, "models[%d].endpoint: longer than %d bytes once redacted", i, maxReference)
		}
		out.Models[i].Endpoint = endpoint
	}
	return out, nil
}
