package catalog

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
	"github.com/J466Y/WhiteTower/internal/platform/canonical"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/tooling"
)

// Definitions from tooling reports (plan P1-16, step 4; RFC-0002, section
// 4.1). A report names its tools' definitions by their hashes, and its
// answer lists those the core lacks; the instance then sends them with
// ReportDefinitions. The core recomputes each hash from the members it
// receives, with the canonical JSON of section 4.10 of the contracts, which
// writes integers exactly whatever their size, and stores the definition as
// those canonical bytes, under that hash. Definitions are content-addressed,
// so each is stored once, whatever the number of agents and instances.

// The limits of a ReportDefinitions call (RFC-0002, section 4.2; contracts,
// section 4.10), in bytes. A call over any of them is refused as a whole:
// an enforcement point leaves out what does not fit them (EP-13).
const (
	maxDescription = 16 << 10
	maxSchema      = 64 << 10
	maxAnnotations = 4 << 10
	// maxDefinitionsBytes bounds what one call carries, the contracts'
	// message limit (section 4.8), which the transport checks too.
	maxDefinitionsBytes = 4 << 20
	// maxCanonical bounds the canonical bytes of a stored definition, as
	// the database does.
	maxCanonical = 1 << 20
)

// The rate limit of ReportDefinitions: one call a second for each instance,
// up to 10 at once, refused beyond it with the delay after which another is
// accepted. The contracts' answer to a rate limit, RESOURCE_EXHAUSTED, is
// general (sections 4.6 and 4.7), so the limit changes no contract (the
// reviewer's decision 2 of 2026-12-02).
const (
	definitionCallsPerSecond = 1
	definitionBurst          = 10
)

// ReportedDefinition is a tool's definition, as RegistryService.ReportDefinitions
// carries it: the members that its hash covers (contracts, section 4.10).
// Its text is untrusted.
type ReportedDefinition struct {
	// Name is the tool's name.
	Name string
	// Title and Description are an MCP tool's, nil when it has none.
	Title, Description *string
	// InputSchema, OutputSchema and Annotations are JSON text, empty when
	// the tool has none.
	InputSchema, OutputSchema, Annotations []byte
}

// preparedDefinition is a definition as the core recomputed it.
type preparedDefinition struct {
	name      string
	sha256    string
	hash      []byte
	canonical []byte
}

// RecordDefinitions stores the definitions that a ReportDefinitions call
// carries, each under the hash that the core recomputes, and returns the
// recomputed hashes of those it refused, in lowercase hexadecimal, in the
// order of the call. It stores a definition only when a current report of
// the calling instance, about one of the agents in its scope, names its hash
// for a tool of its name, and recorded it within the agent's bound on what
// waits for review: a definition left out by the bound is not stored
// (CORE-13), and no instance makes the core store bytes that no report
// names. It refuses the others on their own, and still stores these (CORE-2;
// the reviewer's decision 4 of 2026-12-02).
//
// It refuses the call as a whole when its instance calls more often than
// its rate limit allows, then when it is over a limit of section 4.10 or
// holds a definition that has no canonical JSON, which no conforming
// enforcement point sends, since such a tool is reported without a hash.
// Storing a definition takes no lock on what the catalog holds: the bytes it
// writes are what a hash that a report recorded names already, so no event
// records them.
func (c *Catalog) RecordDefinitions(ctx context.Context, caller ReportCaller, definitions []ReportedDefinition) ([]string, error) {
	if ok, wait := c.definitions.Allow(caller.Instance.String(), c.clk.Now()); !ok {
		return nil, &Refusal{
			Kind: Exhausted, RetryAfter: wait,
			Detail: "an instance sends definitions at most once a second, a few at once: retry later",
		}
	}
	prepared, err := prepareDefinitions(definitions)
	if err != nil {
		return nil, err
	}
	refused := []string{}
	if len(prepared) == 0 {
		return refused, nil
	}
	params := catalogdb.NamedDefinitionsParams{InstanceID: &caller.Instance, AgentIds: nonNil(caller.Agents)}
	for _, d := range prepared {
		params.Hashes = append(params.Hashes, d.hash)
	}
	named, err := catalogdb.New(c.db).NamedDefinitions(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("reading the definitions that the instance's reports name: %w", err)
	}
	accepted := map[string]bool{}
	for _, row := range named {
		accepted[hex.EncodeToString(row.DefinitionSha256)+"\x00"+row.Name] = true
	}
	store := catalogdb.StoreDefinitionsParams{StoredAt: c.clk.Now().UTC()}
	for _, d := range prepared {
		if !accepted[d.sha256+"\x00"+d.name] {
			refused = append(refused, d.sha256)
			continue
		}
		store.Hashes, store.Canonicals = append(store.Hashes, d.hash), append(store.Canonicals, d.canonical)
	}
	if len(store.Hashes) == 0 {
		return refused, nil
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		if err := catalogdb.New(tx).StoreDefinitions(ctx, store); err != nil {
			return fmt.Errorf("storing definitions: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refused, nil
}

// prepareDefinitions checks the definitions of a call against the limits of
// section 4.10, and recomputes each one's canonical JSON and hash, once for
// each hash. It refuses as a whole a call over a limit, and one that holds a
// definition that is not JSON or has no canonical JSON, naming the
// definition at fault by its position, never what it holds.
func prepareDefinitions(definitions []ReportedDefinition) ([]preparedDefinition, error) {
	total := 0
	for _, d := range definitions {
		total += len(d.Name) + len(value(d.Title)) + len(value(d.Description)) + len(d.InputSchema) + len(d.OutputSchema) + len(d.Annotations)
	}
	if total > maxDefinitionsBytes {
		return nil, refuse(Invalid, "a call carries at most %d bytes of definitions", maxDefinitionsBytes)
	}
	seen := map[string]bool{}
	var prepared []preparedDefinition
	for i, d := range definitions {
		at := fmt.Sprintf("definitions[%d]", i)
		if err := d.validate(at); err != nil {
			return nil, err
		}
		def, err := tooling.ReportedDefinition(d.Name, d.Title, d.Description, d.InputSchema, d.OutputSchema, d.Annotations)
		switch {
		case errors.Is(err, canonical.ErrNoCanonicalJSON):
			return nil, refuse(Invalid, "%s: no canonical JSON, as a number beyond a double, a member name that repeats or a lone surrogate leaves it", at)
		case err != nil:
			return nil, refuse(Invalid, "%s: a schema or annotations that are not JSON text", at)
		case len(def.CanonicalJSON) > maxCanonical:
			return nil, refuse(Invalid, "%s: longer than %d bytes as canonical JSON", at, maxCanonical)
		case seen[def.SHA256]:
			continue
		}
		seen[def.SHA256] = true
		hash, err := hex.DecodeString(def.SHA256)
		if err != nil {
			return nil, fmt.Errorf("decoding a definition hash: %w", err)
		}
		prepared = append(prepared, preparedDefinition{name: d.Name, sha256: def.SHA256, hash: hash, canonical: def.CanonicalJSON})
	}
	return prepared, nil
}

// validate refuses a definition over the limits of section 4.10. Its name
// follows a reported tool's rules, since it names one; its title and
// description need only be UTF-8, which a string of JSON is, since the core
// must recompute the hash that an enforcement point computed of them.
func (d *ReportedDefinition) validate(at string) error {
	if err := checkText(at+".name", d.Name, maxName, true, true); err != nil {
		return err
	}
	for _, f := range []struct {
		field    string
		text     *string
		maxBytes int
	}{{".title", d.Title, maxName}, {".description", d.Description, maxDescription}} {
		switch {
		case f.text == nil:
		case len(*f.text) > f.maxBytes:
			return refuse(Invalid, "%s%s: longer than %d bytes", at, f.field, f.maxBytes)
		case !utf8.ValidString(*f.text):
			return refuse(Invalid, "%s%s: not UTF-8", at, f.field)
		}
	}
	for _, f := range []struct {
		field    string
		json     []byte
		maxBytes int
	}{{".inputSchema", d.InputSchema, maxSchema}, {".outputSchema", d.OutputSchema, maxSchema}, {".annotations", d.Annotations, maxAnnotations}} {
		if len(f.json) > f.maxBytes {
			return refuse(Invalid, "%s%s: longer than %d bytes", at, f.field, f.maxBytes)
		}
	}
	return nil
}
