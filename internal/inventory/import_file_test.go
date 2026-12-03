package inventory

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/J466Y/WhiteTower/api/openapi"
)

const importUseCase = "0192f1c2-7a3b-7c4d-8e5f-0000000000c1"

// importAgentYAML is an agent of an import's file with the members that it
// must give, under the agents of a file, with extra members after them.
func importAgentYAML(slug string, extra ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  - slug: %s\n", slug)
	b.WriteString("    name: Invoice triage\n")
	b.WriteString("    description: Sorts the invoices that suppliers send.\n")
	b.WriteString("    kind: in_house\n")
	b.WriteString("    framework: langgraph\n")
	b.WriteString("    deploymentLocation: eu-west-1\n")
	b.WriteString("    environments: [production]\n")
	b.WriteString("    riskTier: high\n")
	b.WriteString("    dataCategories: [financial_data]\n")
	fmt.Fprintf(&b, "    useCaseId: %s\n", importUseCase)
	for _, e := range extra {
		b.WriteString("    " + e + "\n")
	}
	return b.String()
}

// importFileYAML is a file of the agents given.
func importFileYAML(agents ...string) string {
	return "version: 1\nagents:\n" + strings.Join(agents, "")
}

func TestTheReaderReadsTheAgentsOfAFile(t *testing.T) {
	file := importFileYAML(
		importAgentYAML("invoice-triage"),
		importAgentYAML("contract-review",
			`vendor: ""`,
			"aiActClassification: limited",
			"ownerEmail: alice@example.org",
			`labels: {team: legal, "cost/unit": "007"}`,
			"harness:",
			"  description: |",
			"    Runs in a container without network.",
			"haltMode: block",
			"drillEligible: true",
		),
	)
	agents, err := readImport([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != 2 {
		t.Fatalf("read %d agents, want 2", len(agents))
	}
	minimal, full := agents[0], agents[1]
	if minimal.at != (place{agent: 1, line: 3}) || full.at != (place{agent: 2, line: 13}) {
		t.Errorf("the agents start at %+v and %+v", minimal.at, full.at)
	}
	want := NewAgent{
		Slug: "invoice-triage", Name: "Invoice triage", Description: "Sorts the invoices that suppliers send.",
		Kind: "in_house", Framework: "langgraph", DeploymentLocation: "eu-west-1", Environments: []string{"production"},
		RiskTier: "high", DataCategories: []string{"financial_data"}, UseCaseID: uuid.MustParse(importUseCase),
	}
	if p := minimal.proposal; p.Slug != want.Slug || p.Name != want.Name || p.Description != want.Description ||
		p.Kind != want.Kind || p.Framework != want.Framework || p.DeploymentLocation != want.DeploymentLocation ||
		!slices.Equal(p.Environments, want.Environments) || p.RiskTier != want.RiskTier ||
		!slices.Equal(p.DataCategories, want.DataCategories) || p.UseCaseID != want.UseCaseID ||
		p.Vendor != "" || p.AIActClassification != "" || p.Labels != nil || p.Harness != nil || p.HaltMode != "" || p.DrillEligible {
		t.Errorf("the minimal agent's proposal is %+v", p)
	}
	// An edit takes the members that the file gives, and keeps the others.
	ch := minimal.changes
	if ch.Name == nil || ch.Description == nil || ch.DeploymentLocation == nil || ch.Environments == nil ||
		ch.RiskTier == nil || ch.DataCategories == nil || ch.UseCaseID == nil || ch.Framework == nil {
		t.Errorf("the minimal agent's changes leave out a member that it gives: %+v", ch)
	}
	if ch.Vendor != nil || ch.AIActClassification != nil || ch.Labels != nil || ch.Harness != nil ||
		ch.HaltMode != nil || ch.DrillEligible != nil || minimal.ownerEmail != nil {
		t.Errorf("the minimal agent's changes hold a member that it does not give: %+v", ch)
	}
	p, ch := full.proposal, full.changes
	if ch.Vendor == nil || *ch.Vendor != "" || p.AIActClassification != "limited" || *ch.AIActClassification != "limited" ||
		full.ownerEmail == nil || *full.ownerEmail != "alice@example.org" ||
		!maps.Equal(p.Labels, map[string]string{"team": "legal", "cost/unit": "007"}) || !maps.Equal(*ch.Labels, p.Labels) ||
		p.Harness == nil || p.Harness.Description != "Runs in a container without network.\n" || ch.Harness == nil ||
		p.HaltMode != "block" || *ch.HaltMode != "block" || !p.DrillEligible || !*ch.DrillEligible {
		t.Errorf("the full agent is %+v, with the changes %+v", p, ch)
	}
}

// Security test ST-91: An import grants nothing from a file that the reader
// refuses or that goes beyond its bounds: whatever YAML lets a file say that
// the format does not, and every rule that needs nothing but the file,
// refuses the whole file, saying where, without echoing what the file wrote
// where it is not one of the format's own names.
func TestTheReaderRefusesWhatTheFormatDoesNotAllow(t *testing.T) {
	agent := importAgentYAML("invoice-triage")
	many := make([]string, maxImportAgents+1)
	for i := range many {
		many[i] = importAgentYAML(fmt.Sprintf("agent-%d", i))
	}
	bomb := "version: 1\nagents:\n" + agent + "    labels: &a {x: y}\n" +
		"x0: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nx1: [*b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
	cases := []struct{ name, file, want string }{
		{"text that is not UTF-8", "version: 1\nagents: \xff\n", "the file is not UTF-8 text"},
		{"an empty file", "", "the file holds no YAML document"},
		{"comments only", "# nothing\n", "the file holds no YAML document"},
		{"two documents", importFileYAML(agent) + "---\nversion: 1\n", "the file holds more than one YAML document"},
		{"text that is not YAML", "version: 1\nagents: [\n", "line 2: the file is not valid YAML"},
		{"a list at the root", "- version: 1\n", "line 1: the file must be a mapping"},
		{"an anchor at the root", "&root\nversion: 1\nagents: []\n", "line 1: an anchor"},
		{"no version", "agents:\n" + agent, "line 1: version is required"},
		{"another version", "version: 2\nagents:\n" + agent, "line 1: version must be 1"},
		{"a version that is text", "version: \"1\"\nagents:\n" + agent, "line 1: version must be 1"},
		{"no agents", "version: 1\n", "line 1: agents is required"},
		{"agents that are not a list", "version: 1\nagents: {}\n", "line 2: agents must be a list"},
		{"no agent", "version: 1\nagents: []\n", "line 2: agents is empty"},
		{"too many agents", importFileYAML(many...), "line 3: the file has more than 500 agents"},
		{"an unknown member of the file", importFileYAML(agent) + "s3cr3t: x\n", "line 13: a member that the format does not know"},
		{"an unknown member of an agent", importFileYAML(importAgentYAML("a", "s3cr3t: x")), "agent 1, line 13: a member that the format does not know"},
		{"a member that is not text", importFileYAML(importAgentYAML("a", "[s3cr3t]: x")), "agent 1, line 13: a member that the format does not know"},
		{"a member twice", importFileYAML(importAgentYAML("a", "name: Again")), `agent 1, line 13: the member "name" twice`},
		{"a member of the file twice", importFileYAML(agent) + "version: 1\n", `line 13: the member "version" twice`},
		{"a label key twice", importFileYAML(importAgentYAML("a", "labels: {s3cr3t: a, s3cr3t: b}")), "agent 1, line 13: a label key twice"},
		{"an anchor on an agent", "version: 1\nagents:\n  - &s3cr3t\n    " + strings.TrimPrefix(agent, "  - "), "agent 1, line 3: an anchor"},
		{"an anchor on a value", importFileYAML(importAgentYAML("a", "haltMode: &s3cr3t block")), "agent 1, line 13: an anchor"},
		{"an alias", importFileYAML(importAgentYAML("a", "haltMode: &m block"), importAgentYAML("b", "haltMode: *m")), "agent 1, line 13: an anchor"},
		{"an alias bomb", bomb, "agent 1, line 13: an anchor"},
		{"a tag", importFileYAML(importAgentYAML("a", "haltMode: !!str block")), "agent 1, line 13: a tag"},
		{"a custom tag", importFileYAML(importAgentYAML("a", "haltMode: !s3cr3t block")), "agent 1, line 13: a tag"},
		{"a null", importFileYAML(importAgentYAML("a", "vendor: ~")), "agent 1, line 13: vendor must be text"},
		{"an empty value", importFileYAML(importAgentYAML("a", "vendor:")), "agent 1, line 13: vendor must be text"},
		{"a number for text", importFileYAML(importAgentYAML("a", "haltMode: 007")), "agent 1, line 13: haltMode must be text"},
		{"a boolean for text", importFileYAML(importAgentYAML("a", "haltMode: true")), "agent 1, line 13: haltMode must be text"},
		{"a date for text", importFileYAML(importAgentYAML("a", "haltMode: 2026-12-03")), "agent 1, line 13: haltMode must be text"},
		{"a boolean in another spelling", importFileYAML(importAgentYAML("a", "drillEligible: True")), "agent 1, line 13: drillEligible must be true or false"},
		{"text for a boolean", importFileYAML(importAgentYAML("a", "drillEligible: yes")), "agent 1, line 13: drillEligible must be true or false"},
		{"labels that are not a mapping", importFileYAML(importAgentYAML("a", "labels: [team]")), "agent 1, line 13: labels must be a mapping"},
		{"a label nested deeper", importFileYAML(importAgentYAML("a", "labels: {team: {s3cr3t: x}}")), "agent 1, line 13: a label value must be text"},
		{"a label key that is not text", importFileYAML(importAgentYAML("a", "labels: {[s3cr3t]: x}")), "agent 1, line 13: a label key must be text"},
		{"environments nested deeper", importFileYAML(strings.Replace(agent, "[production]", "[[production]]", 1)), "agent 1, line 9: each entry of environments must be text"},
		{"environments that are not a list", importFileYAML(strings.Replace(agent, "[production]", "production", 1)), "agent 1, line 9: environments must be a list of texts"},
		{"a harness nested deeper", importFileYAML(importAgentYAML("a", "harness: {description: {s3cr3t: x}}")), "agent 1, line 13: harness.description must be text"},
		{"a harness without its description", importFileYAML(importAgentYAML("a", "harness: {}")), "agent 1, line 13: harness.description is required"},
		{"an unknown member of a harness", importFileYAML(importAgentYAML("a", "harness: {description: x, s3cr3t: y}")), "agent 1, line 13: a member that the format does not know"},
		{"a NUL character", importFileYAML(importAgentYAML("a", `vendor: "a\0b"`)), "agent 1, line 13: vendor must be UTF-8 text without NUL characters"},
		{"a huge text", importFileYAML(importAgentYAML("a", "vendor: "+strings.Repeat("x", maxImportText+1))), "agent 1, line 13: vendor has more than 4000 characters"},
		{"a member that it must give left out", importFileYAML(strings.Replace(agent, "    kind: in_house\n", "", 1)), "agent 1, line 3: kind is required"},
		{"a use case that is no UUID", importFileYAML(strings.Replace(agent, importUseCase, "s3cr3t", 1)), "agent 1, line 12: useCaseId must be a UUID"},
		{"an owner's address without @", importFileYAML(importAgentYAML("a", "ownerEmail: s3cr3t")), "agent 1, line 3: ownerEmail must be an email address"},
		{"an empty owner's address", importFileYAML(importAgentYAML("a", `ownerEmail: ""`)), "agent 1, line 3: ownerEmail is required"},
		{"a long owner's address", importFileYAML(importAgentYAML("a", "ownerEmail: a@"+strings.Repeat("x", maxEmail))), "agent 1, line 3: ownerEmail has more than 320 characters"},
		{"a malformed slug", importFileYAML(importAgentYAML("S3CR3T")), "agent 1, line 3: slug must have 1 to 63 lowercase letters, digits and inner hyphens"},
		{"another kind", importFileYAML(strings.Replace(agent, "kind: in_house", "kind: alien", 1)), "agent 1, line 3: kind must be one of in_house, third_party"},
		{"neither a vendor nor a framework", importFileYAML(strings.Replace(agent, "    framework: langgraph\n", "", 1)), "agent 1, line 3: a vendor or a framework is required (INV-01)"},
		{"another risk tier", importFileYAML(strings.Replace(agent, "riskTier: high", "riskTier: extreme", 1)), "agent 1, line 3: riskTier must be one of low, medium, high, critical"},
		{"a slug twice", importFileYAML(agent, importAgentYAML("contract-review"), agent), "agent 3, line 23: slug invoice-triage is the slug of agent 1 too"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			agents, err := readImport([]byte(c.file))
			var r *Refusal
			if !errors.As(err, &r) || r.Kind != Invalid {
				t.Fatalf("got %d agents and %v, want an Invalid refusal", len(agents), err)
			}
			if r.Detail != c.want && !strings.HasPrefix(r.Detail, c.want) {
				t.Errorf("got %q, want %q", r.Detail, c.want)
			}
			if strings.Contains(r.Detail, "s3cr3t") {
				t.Errorf("%q echoes what the file wrote", r.Detail)
			}
		})
	}
}

// A file of the largest size the import reads is refused before it is
// parsed.
func TestTheReaderRefusesAFileLargerThanItsBound(t *testing.T) {
	_, err := readImport([]byte(importFileYAML(importAgentYAML("a")) + "#" + strings.Repeat("x", maxImportBytes)))
	var r *Refusal
	if !errors.As(err, &r) || r.Detail != "the file is larger than 1 MiB" {
		t.Fatalf("got %v, want the refusal of a file larger than 1 MiB", err)
	}
}

// The members that the reader knows, those it requires and the bound of the
// agents are those of the OpenAPI document, which tells clients the format.
func TestTheReaderAndTheOpenAPIDocumentShareTheFormat(t *testing.T) {
	var document any
	if err := yaml.Unmarshal(openapi.Document, &document); err != nil {
		t.Fatal(err)
	}
	properties := func(schema string) []string {
		return slices.Sorted(maps.Keys(member(t, document, "components", "schemas", schema, "properties").(map[string]any)))
	}
	keys := func(m map[string]readMember) []string { return slices.Sorted(maps.Keys(m)) }
	var described bool
	for name, pair := range map[string][2][]string{
		"AgentImport":   {properties("AgentImport"), keys(fileMembers(new(bool), new([]importedAgent)))},
		"ImportedAgent": {properties("ImportedAgent"), keys((&importedAgent{}).members())},
		"Harness":       {properties("Harness"), keys(harnessMembers(&Harness{}, &described))},
	} {
		if !slices.Equal(pair[0], pair[1]) {
			t.Errorf("%s has the members %v in the OpenAPI document, %v in the reader", name, pair[0], pair[1])
		}
	}
	var required []string
	for _, r := range member(t, document, "components", "schemas", "ImportedAgent", "required").([]any) {
		required = append(required, r.(string))
	}
	if slices.Sort(required); !slices.Equal(required, slices.Sorted(slices.Values(importRequired))) {
		t.Errorf("ImportedAgent requires %v in the OpenAPI document, %v in the reader", required, importRequired)
	}
	if most := member(t, document, "components", "schemas", "AgentImport", "properties", "agents", "maxItems"); most != maxImportAgents {
		t.Errorf("the OpenAPI document bounds the agents of a file at %v, the reader at %d", most, maxImportAgents)
	}
}

// Security test ST-91: Whatever a file holds, the reader refuses it or reads
// agents from it, within the bounds of the format: it never fails otherwise,
// and every agent that it reads holds what a proposal would take, under a
// slug that no other agent of the file has.
func FuzzReadImport(f *testing.F) {
	agent := importAgentYAML("invoice-triage")
	for _, seed := range []string{
		importFileYAML(agent),
		importFileYAML(agent, importAgentYAML("contract-review", "ownerEmail: alice@example.org", "labels: {team: legal}",
			"harness: {description: x}", "drillEligible: false", `vendor: ""`)),
		"version: 1\nagents:\n" + strings.Repeat("- ", 5000) + "x\n",
		"version: 1\nagents: " + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "\n",
		"version: 1\nagents:\n" + agent + "    labels: &a {x: y}\nx: &b [*a, *a, *a, *a]\ny: [*b, *b, *b, *b]\n",
		"version: 1\nagents: &a\n" + agent,
		importFileYAML(agent) + "---\n" + importFileYAML(agent),
		importFileYAML(importAgentYAML("a", "name: Again", "labels: {k: a, k: b}")),
		importFileYAML(importAgentYAML("a", "description: "+strings.Repeat("x", 70000))),
		importFileYAML(importAgentYAML("a", "vendor: ~", "harness: null")),
		"version: 1\nagents:\n" + agent + "    name: \xff\xfe\n",
		"\uFEFF" + importFileYAML(agent),
		"\xFF\xFE" + importFileYAML(agent),
		importFileYAML(importAgentYAML("a", `vendor: "\0"`, "haltMode: !!binary aGVsbG8=")),
		"version: 1\nagents:\n- {slug: a, <<: {name: x}}\n",
		"? [a]\n: b\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		agents, err := readImport(data)
		if err != nil {
			var r *Refusal
			if !errors.As(err, &r) || r.Kind != Invalid {
				t.Fatalf("%v, want an Invalid refusal", err)
			}
			return
		}
		if len(agents) == 0 || len(agents) > maxImportAgents {
			t.Fatalf("read %d agents, want 1 to %d", len(agents), maxImportAgents)
		}
		slugs := map[string]bool{}
		for _, a := range agents {
			if _, err := a.proposal.draft(); err != nil {
				t.Errorf("agent %d passed the reader, but a proposal refuses it: %v", a.at.agent, err)
			}
			if slugs[a.proposal.Slug] {
				t.Errorf("slug %q passed twice", a.proposal.Slug)
			}
			slugs[a.proposal.Slug] = true
		}
	})
}
