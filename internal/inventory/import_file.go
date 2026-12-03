package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"
)

// The bounds of an import's file (plan P1-04, step 11; the review of
// 2026-12-03).
const (
	// maxImportBytes is the console listener's bound on a request body,
	// which the import checks again: a file is read whole before it is
	// parsed.
	maxImportBytes = 1 << 20
	// maxImportAgents bounds the agents of one file, and so how long an
	// import holds the deployment's one place for imports.
	maxImportAgents = 500
	// maxImportText bounds each text of the file before the rules of its
	// member check it: the longest that a member takes, a description's.
	maxImportText = 4000
	// maxEmail is the bound of principals.email.
	maxEmail = 320
)

// importedAgent is an agent of an import's file, as the reader read it.
type importedAgent struct {
	// at is the agent's position in the file and the line where it starts.
	at place
	// proposal is what the file gives, as a proposal takes it: draft sets
	// the defaults of the members that the file leaves out.
	proposal NewAgent
	// changes are the members that the file gives, as an edit takes them,
	// but the kind, which never changes.
	changes AgentChanges
	// ownerEmail is the email address of the person who should own the
	// agent, or nil when the file names none.
	ownerEmail *string
}

// place is where the reader is in the file: the agent's position, from 1,
// or 0 outside the agents, and a line.
type place struct{ agent, line int }

// on is the same agent at another line.
func (p place) on(line int) place { return place{p.agent, line} }

// refuse refuses the file, saying where. A refusal quotes the name of a
// member only when it is one of the format's own, and never a value that the
// file holds, so that nothing a client wrote is echoed back (threat model,
// T-10), but in the inventory's own refusals, which the API's operations
// answer too.
func (p place) refuse(format string, args ...any) *Refusal {
	where := fmt.Sprintf("line %d: ", p.line)
	if p.agent > 0 {
		where = fmt.Sprintf("agent %d, line %d: ", p.agent, p.line)
	}
	return refuse(Invalid, where+format, args...)
}

// within prefixes a refusal of the inventory with where it was found.
func (p place) within(err error) error {
	var r *Refusal
	if errors.As(err, &r) {
		return p.refuse("%s", r.Detail)
	}
	return err
}

// yamlLine finds the line in an error of the YAML parser, whose words the
// reader does not pass on.
var yamlLine = regexp.MustCompile(`line (\d+)`)

// readImport reads an import's file strictly (INV-10): one YAML document of
// UTF-8 text, a mapping of the members version and agents, each agent a
// mapping of the members of ImportedAgent in the OpenAPI document, nested no
// deeper than the format, without anchors, aliases, tags, duplicate keys,
// unknown members or nulls, and with text where the format takes text. It
// then checks every agent against every rule that needs nothing but the
// file, as a proposal would, and refuses a slug that comes twice. Any of it
// refuses the whole file, saying where.
func readImport(data []byte) ([]importedAgent, error) {
	if len(data) > maxImportBytes {
		return nil, refuse(Invalid, "the file is larger than 1 MiB")
	}
	if !utf8.Valid(data) {
		return nil, refuse(Invalid, "the file is not UTF-8 text")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, refuse(Invalid, "the file holds no YAML document")
		}
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			return nil, refuse(Invalid, "line %s: the file is not valid YAML", m[1])
		}
		return nil, refuse(Invalid, "the file is not valid YAML")
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, refuse(Invalid, "the file holds more than one YAML document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, refuse(Invalid, "the file holds no YAML document")
	}
	root := doc.Content[0]
	if err := plain(root, place{line: root.Line}); err != nil {
		return nil, err
	}
	var agents []importedAgent
	version := false
	err := mapping(root, place{line: root.Line}, "the file", fileMembers(&version, &agents))
	switch {
	case err != nil:
		return nil, err
	case !version:
		return nil, place{line: root.Line}.refuse("version is required")
	case agents == nil:
		return nil, place{line: root.Line}.refuse("agents is required")
	}
	return agents, nil
}

// fileMembers returns how to read the members of the file: whether it gives
// the version, 1, and its agents.
func fileMembers(version *bool, agents *[]importedAgent) map[string]readMember {
	return map[string]readMember{
		"version": func(v *yaml.Node, at place) error {
			if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!int" || v.Value != "1" {
				return at.refuse("version must be 1")
			}
			*version = true
			return nil
		},
		"agents": func(v *yaml.Node, at place) error {
			var err error
			*agents, err = readAgents(v, at)
			return err
		},
	}
}

// readAgents reads the agents of the file, and checks each one, then that no
// slug comes twice.
func readAgents(v *yaml.Node, at place) ([]importedAgent, error) {
	if v.Kind != yaml.SequenceNode {
		return nil, at.refuse("agents must be a list")
	}
	switch n := len(v.Content); {
	case n == 0:
		return nil, at.refuse("agents is empty")
	case n > maxImportAgents:
		return nil, at.refuse("the file has more than %d agents", maxImportAgents)
	}
	agents := make([]importedAgent, len(v.Content))
	first := map[string]int{}
	for i, n := range v.Content {
		a := &agents[i]
		a.at = place{agent: i + 1, line: n.Line}
		if err := plain(n, a.at); err != nil {
			return nil, err
		}
		if err := a.read(n); err != nil {
			return nil, err
		}
		if err := a.check(); err != nil {
			return nil, err
		}
		if j, twice := first[a.proposal.Slug]; twice {
			return nil, a.at.refuse("slug %s is the slug of agent %d too", a.proposal.Slug, j)
		}
		first[a.proposal.Slug] = a.at.agent
	}
	return agents, nil
}

// readMember reads the value of one member of a mapping.
type readMember func(v *yaml.Node, at place) error

// mapping reads a mapping of the format, each of whose members it knows,
// once each: a key that is not one of them is refused, by its line alone.
func mapping(n *yaml.Node, at place, what string, members map[string]readMember) error {
	if n.Kind != yaml.MappingNode {
		return at.refuse("%s must be a mapping", what)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if err := plain(k, at.on(k.Line)); err != nil {
			return err
		}
		read, known := members[k.Value]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || !known {
			return at.on(k.Line).refuse("a member that the format does not know")
		}
		if seen[k.Value] {
			return at.on(k.Line).refuse("the member %q twice", k.Value)
		}
		seen[k.Value] = true
		if err := plain(v, at.on(v.Line)); err != nil {
			return err
		}
		if err := read(v, at.on(v.Line)); err != nil {
			return err
		}
	}
	return nil
}

// plain refuses what YAML lets a file say that the format never needs: an
// anchor, an alias or a tag. A tag could only change what a value reads as,
// which the format decides itself.
func plain(n *yaml.Node, at place) error {
	switch {
	case n.Kind == yaml.AliasNode:
		return at.refuse("an alias")
	case n.Anchor != "":
		return at.refuse("an anchor")
	case n.Style&yaml.TaggedStyle != 0:
		return at.refuse("a tag")
	}
	return nil
}

// text reads a text member: a scalar that YAML reads as a string, so that a
// number, a boolean, a date or a null is refused rather than read as text.
func text(v *yaml.Node, at place, name string) (string, error) {
	if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!str" {
		return "", at.refuse("%s must be text, quoted where YAML would read it as something else", name)
	}
	if err := plainText(name, v.Value, maxImportText); err != nil {
		return "", at.within(err)
	}
	return v.Value, nil
}

// texts reads a list of texts.
func texts(v *yaml.Node, at place, name string) ([]string, error) {
	if v.Kind != yaml.SequenceNode {
		return nil, at.refuse("%s must be a list of texts", name)
	}
	list := make([]string, 0, len(v.Content))
	for _, item := range v.Content {
		if err := plain(item, at.on(item.Line)); err != nil {
			return nil, err
		}
		s, err := text(item, at.on(item.Line), "each entry of "+name)
		if err != nil {
			return nil, err
		}
		list = append(list, s)
	}
	return list, nil
}

// labelsOf reads the labels of an agent: a mapping of texts to texts, whose
// keys the file chooses, so a refusal names a key by its line alone. labels
// checks their syntax and their bounds.
func labelsOf(v *yaml.Node, at place) (map[string]string, error) {
	if v.Kind != yaml.MappingNode {
		return nil, at.refuse("labels must be a mapping")
	}
	set := make(map[string]string, len(v.Content)/2)
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		for _, n := range []*yaml.Node{k, val} {
			if err := plain(n, at.on(n.Line)); err != nil {
				return nil, err
			}
		}
		key, err := text(k, at.on(k.Line), "a label key")
		if err != nil {
			return nil, err
		}
		if _, twice := set[key]; twice {
			return nil, at.on(k.Line).refuse("a label key twice")
		}
		if set[key], err = text(val, at.on(val.Line), "a label value"); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// boolean reads a member that is true or false, and nothing else YAML reads
// as a boolean.
func boolean(v *yaml.Node, at place, name string) (bool, error) {
	if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!bool" || (v.Value != "true" && v.Value != "false") {
		return false, at.refuse("%s must be true or false", name)
	}
	return v.Value == "true", nil
}

// read reads the members of an agent of the file, and refuses one that
// leaves out a member that it must give.
func (a *importedAgent) read(n *yaml.Node) error {
	given := map[string]bool{}
	members := a.members()
	for name, read := range members {
		members[name] = func(v *yaml.Node, at place) error {
			given[name] = true
			return read(v, at)
		}
	}
	if err := mapping(n, a.at, "an agent", members); err != nil {
		return err
	}
	for _, name := range importRequired {
		if !given[name] {
			return a.at.refuse("%s is required", name)
		}
	}
	return nil
}

// importRequired are the members that an agent of the file must give: those
// that ProposeAgentRequest requires.
var importRequired = []string{
	"slug", "name", "description", "kind", "deploymentLocation", "environments", "riskTier",
	"dataCategories", "useCaseId",
}

// members returns how to read each member of an agent of the file into a:
// the members of ProposeAgentRequest, and the owner's email address. A test
// keeps them equal to those of ImportedAgent in the OpenAPI document.
func (a *importedAgent) members() map[string]readMember {
	p, ch := &a.proposal, &a.changes
	textMember := func(name string, dst *string, change **string) readMember {
		return func(v *yaml.Node, at place) error {
			s, err := text(v, at, name)
			if err != nil {
				return err
			}
			*dst = s
			if change != nil {
				*change = &s
			}
			return nil
		}
	}
	listMember := func(name string, dst *[]string, change **[]string) readMember {
		return func(v *yaml.Node, at place) error {
			list, err := texts(v, at, name)
			if err != nil {
				return err
			}
			*dst, *change = list, &list
			return nil
		}
	}
	return map[string]readMember{
		"slug":                textMember("slug", &p.Slug, nil),
		"name":                textMember("name", &p.Name, &ch.Name),
		"description":         textMember("description", &p.Description, &ch.Description),
		"kind":                textMember("kind", &p.Kind, nil),
		"vendor":              textMember("vendor", &p.Vendor, &ch.Vendor),
		"framework":           textMember("framework", &p.Framework, &ch.Framework),
		"deploymentLocation":  textMember("deploymentLocation", &p.DeploymentLocation, &ch.DeploymentLocation),
		"environments":        listMember("environments", &p.Environments, &ch.Environments),
		"riskTier":            textMember("riskTier", &p.RiskTier, &ch.RiskTier),
		"aiActClassification": textMember("aiActClassification", &p.AIActClassification, &ch.AIActClassification),
		"dataCategories":      listMember("dataCategories", &p.DataCategories, &ch.DataCategories),
		"useCaseId": func(v *yaml.Node, at place) error {
			s, err := text(v, at, "useCaseId")
			if err != nil {
				return err
			}
			id, err := uuid.Parse(s)
			if err != nil {
				return at.refuse("useCaseId must be a UUID")
			}
			p.UseCaseID, ch.UseCaseID = id, &id
			return nil
		},
		"ownerEmail": func(v *yaml.Node, at place) error {
			s, err := text(v, at, "ownerEmail")
			a.ownerEmail = &s
			return err
		},
		"labels": func(v *yaml.Node, at place) error {
			set, err := labelsOf(v, at)
			if err != nil {
				return err
			}
			p.Labels, ch.Labels = set, &set
			return nil
		},
		"harness": func(v *yaml.Node, at place) error {
			h := &Harness{}
			described := false
			if err := mapping(v, at, "harness", harnessMembers(h, &described)); err != nil {
				return err
			}
			if !described {
				return at.refuse("harness.description is required")
			}
			p.Harness, ch.Harness = h, h
			return nil
		},
		"haltMode": textMember("haltMode", &p.HaltMode, &ch.HaltMode),
		"drillEligible": func(v *yaml.Node, at place) error {
			b, err := boolean(v, at, "drillEligible")
			if err != nil {
				return err
			}
			p.DrillEligible, ch.DrillEligible = b, &b
			return nil
		},
	}
}

// harnessMembers returns how to read the members of a harness into h, and
// whether its description was given.
func harnessMembers(h *Harness, described *bool) map[string]readMember {
	return map[string]readMember{
		"description": func(v *yaml.Node, at place) error {
			s, err := text(v, at, "harness.description")
			h.Description, *described = s, true
			return err
		},
	}
}

// check refuses an agent of the file that breaks a rule that needs nothing
// but the file: the rules of a proposal, in its words, and an owner's email
// address that cannot be one. A file names a vendor or a framework for every
// agent, the agents it edits too, as INV-01 asks of a proposal.
func (a *importedAgent) check() error {
	if _, err := a.proposal.draft(); err != nil {
		return a.at.within(err)
	}
	if a.ownerEmail == nil {
		return nil
	}
	if err := required("ownerEmail", *a.ownerEmail, maxEmail); err != nil {
		return a.at.within(err)
	}
	if !strings.Contains(*a.ownerEmail, "@") {
		return a.at.refuse("ownerEmail must be an email address")
	}
	return nil
}
