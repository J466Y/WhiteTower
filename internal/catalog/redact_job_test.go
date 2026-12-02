package catalog_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/govstate"
)

// Two secrets of the kind that services put in a URL's path, which the
// redaction rules of these tests name.
const (
	secretA = "NjA4Y2M2ZjctZTk2YS00ZmM2LTk0Y2U"
	secretB = "ZDk3MmQ0NzYtMDAxNC00OWQ1LTg5ODQ"
	// zapierRules names the path segment that follows /s/ of Zapier's
	// server, and that follows /k/ of a model gateway.
	zapierRules = `{"url_prefixes": ["https://mcp.zapier.com/s/", "https://gateway.example.net/k/"], "flags": []}`
)

// runRedaction runs the job that applies the redaction rules again.
func (f *fixture) runRedaction(t *testing.T) {
	t.Helper()
	if err := f.cat.RedactionJob().Run(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// redactedEvent is a catalog.redacted event.
type redactedEvent struct {
	Data struct {
		RulesVersion int64             `json:"rules_version"`
		Entries      []redactedEntry   `json:"entries"`
		Actor        map[string]string `json:"actor"`
	} `json:"data"`
}

// redactedEntry is an entry of a catalog.redacted event.
type redactedEntry struct {
	Type                    string `json:"type"`
	Key                     string `json:"key"`
	ReferenceSHA256         string `json:"reference_sha256"`
	PreviousReferenceSHA256 string `json:"previous_reference_sha256"`
	MergedInto              string `json:"merged_into"`
	Discovered              bool   `json:"discovered"`
}

// redactedEntries returns the entries of the catalog.redacted events of the
// version of the rules given, by key.
func (f *fixture) redactedEntries(t *testing.T, version int64) map[string]redactedEntry {
	t.Helper()
	entries := map[string]redactedEntry{}
	for _, e := range f.redactedEvents(t) {
		if e.Data.Actor["type"] != "system" {
			t.Errorf("a redacted event whose actor is %v", e.Data.Actor)
		}
		if e.Data.RulesVersion == version {
			for _, entry := range e.Data.Entries {
				entries[entry.Key] = entry
			}
		}
	}
	return entries
}

// redactedEvents returns the catalog.redacted events, oldest first.
func (f *fixture) redactedEvents(t *testing.T) []redactedEvent {
	t.Helper()
	var found []redactedEvent
	for _, e := range f.events(t, "whitetower.catalog.redacted.v1") {
		var r redactedEvent
		if err := json.Unmarshal(e.Canonical, &r); err != nil {
			t.Fatal(err)
		}
		found = append(found, r)
	}
	return found
}

// zapier is a report of Zapier's MCP server, at the URL that holds the
// secret given, with its tools.
func zapier(secret string, tools ...string) catalog.Report {
	r := catalog.Report{Servers: []catalog.ReportedServer{
		{Reference: "https://mcp.zapier.com/s/" + secret + "/mcp", Transport: "http", Origin: "provider"},
	}}
	for _, name := range tools {
		r.Tools = append(r.Tools, catalog.ReportedTool{Kind: "mcp", Origin: "provider", Server: new(0), Name: name, Definition: sha(string(zapierTool(name, secret)))})
	}
	return r
}

// zapierTool is the definition of a tool of Zapier's server, which differs
// from one account to another.
func zapierTool(name, secret string) []byte {
	return []byte(`{"description":"A tool of account ` + secret[:4] + `.","name":"` + name + `"}`)
}

func TestTheJobRedactsWhatTheCatalogHoldsWhenTheRulesChange(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	// A server that a declaration of pull request 2 stored before the core
	// redacted, with its display form as declared.
	if err := f.exec(t, `INSERT INTO whitetower.catalog_servers (id, key, reference, transport, display_form, first_agent_id, first_seen_at, last_seen_at)
		VALUES (gen_random_uuid(), 'srv', 'stdio:["srv","--token","LEGACY-SECRET"]', 'stdio', 'srv --token LEGACY-SECRET', $1, $2, $2)`, f.agent, epoch); err != nil {
		t.Fatal(err)
	}
	r := zapier(secretA)
	r.Models = []catalog.ReportedModel{{Provider: "openai", Endpoint: "https://gateway.example.net/k/" + secretA + "/v1", Name: "gpt-4o"}}
	f.record(t, f.agent, r)
	server := f.server(t, "zapier")
	if _, err := f.cat.ApproveServer(ctx, f.adam, server.ID, server.Version, nil); err != nil {
		t.Fatal(err)
	}

	// Its first run applies EP-14's own rules, and derives display forms, on
	// what the catalog held before the core redacted.
	f.runRedaction(t)
	if s := f.server(t, "srv"); s.Reference != `stdio:["srv","--token","<redacted>"]` || s.DisplayForm != "srv --token <redacted>" {
		t.Errorf("the server stored before the core redacted: %+v", s)
	}
	if s := f.server(t, "zapier"); !slices.Equal(s.Flags, []string{catalog.FlagSecretInPath}) {
		t.Errorf("the server whose path holds a secret, before a rule names it: %+v", s)
	}

	// A change of the rules redacts what the catalog holds: an entry keeps
	// its key and its status, and loses the flag the rule answers.
	f.rules(t, zapierRules)
	f.runRedaction(t)
	s := f.server(t, "zapier")
	if s.Reference != "https://mcp.zapier.com/s/<redacted>/mcp" || s.DisplayForm != s.Reference || s.Status != "approved" || len(s.Flags) != 0 {
		t.Errorf("the server once the rule names its secret: %+v", s)
	}
	if m := f.model(t, "gateway-example/gpt-4o"); m.Endpoint != "https://gateway.example.net/k/<redacted>/v1" || len(m.Flags) != 0 {
		t.Errorf("the model once the rule names its secret: %+v", m)
	}
	if text := f.databaseText(t); strings.Contains(text, secretA) || strings.Contains(text, "LEGACY-SECRET") {
		t.Fatal("a secret stayed in the database")
	}
	if first := f.redactedEntries(t, 1); len(first) != 1 || first["srv"].PreviousReferenceSHA256 != sha(`stdio:["srv","--token","LEGACY-SECRET"]`) {
		t.Errorf("the entries of the first run %+v", first)
	}
	entries := f.redactedEntries(t, 2)
	if len(entries) != 2 {
		t.Fatalf("the entries of the second run %+v", entries)
	}
	want := map[string][2]string{
		"zapier": {sha("https://mcp.zapier.com/s/" + secretA + "/mcp"), sha("https://mcp.zapier.com/s/<redacted>/mcp")},
		"gateway-example/gpt-4o": {
			sha(`{"endpoint":"https://gateway.example.net/k/` + secretA + `/v1","name":"gpt-4o","provider":"openai"}`),
			sha(`{"endpoint":"https://gateway.example.net/k/<redacted>/v1","name":"gpt-4o","provider":"openai"}`),
		},
	}
	for _, e := range entries {
		if w := want[e.Key]; e.PreviousReferenceSHA256 != w[0] || e.ReferenceSHA256 != w[1] || e.MergedInto != "" {
			t.Errorf("the entry %+v of the event", e)
		}
	}

	// Once applied, a version is not applied again.
	before := len(f.redactedEvents(t))
	f.runRedaction(t)
	if n := len(f.redactedEvents(t)); n != before {
		t.Errorf("%d redacted events after a run with nothing to apply", n-before)
	}
}

// Entries that become one are merged into the discovered one, and the tools
// of a merged server into the tools of their names of the server it became,
// or into new discovered tools; merged entries keep their keys, and the next
// report observes the entries they became.
func TestEntriesThatBecomeOneMergeIntoTheDiscoveredOne(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.record(t, f.agent, zapier(secretA, "search"))
	f.record(t, f.other, zapier(secretB, "search", "extra"))
	merged := mustServerID(t, f, "zapier-2")
	f.rules(t, zapierRules)
	f.runRedaction(t)

	servers, _, err := f.cat.ListServers(ctx, catalog.ServerFilter{}, "", 10)
	if err != nil || len(servers) != 1 || servers[0].Key != "zapier" || servers[0].Reference != "https://mcp.zapier.com/s/<redacted>/mcp" {
		t.Fatalf("servers %+v %v", servers, err)
	}
	_, err = f.cat.GetServer(ctx, merged)
	refused(t, err, catalog.NotFound)
	tools, _, err := f.cat.ListTools(ctx, catalog.ToolFilter{}, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, tool := range tools {
		keys = append(keys, tool.Key)
		if tool.Status != "discovered" || *tool.Server != servers[0].ID {
			t.Errorf("tool %+v", tool)
		}
	}
	if !slices.Equal(keys, []string{"zapier/extra", "zapier/search"}) {
		t.Fatalf("tools %v", keys)
	}
	if n := f.openItems(t, "catalog_review", merged); n != 0 {
		t.Errorf("%d review items of the merged server", n)
	}
	if n := f.openItems(t, "catalog_review", f.tool(t, "zapier/extra").ID); n != 1 {
		t.Errorf("%d review items of the tool that the merge added", n)
	}
	entries := f.redactedEntries(t, 2)
	if !entries["zapier/extra"].Discovered {
		t.Errorf("the tool that the merge added %+v", entries["zapier/extra"])
	}
	for key, into := range map[string]string{
		"zapier": "", "zapier-2": "zapier", "zapier/extra": "", "zapier-2/search": "zapier/search", "zapier-2/extra": "zapier/extra",
	} {
		if e, ok := entries[key]; !ok || e.MergedInto != into {
			t.Errorf("the events name %s merged into %q, want %q: %+v", key, e.MergedInto, into, entries)
		}
	}

	// The other agent's next report, which the core redacts with the rules,
	// observes what the merge made, and its observations of the merged
	// entries end.
	f.record(t, f.other, zapier(secretB, "search", "extra"))
	observed := f.observations(t, f.other, f.caller.Instance)
	for key, current := range map[string]bool{
		"zapier": true, "zapier/search": true, "zapier/extra": true, "zapier-2": false, "zapier-2/search": false, "zapier-2/extra": false,
	} {
		if o, ok := observed[key]; !ok || o.current != current {
			t.Errorf("the observation of %s: %+v, want current %v", key, o, current)
		}
	}
	// The keys of merged entries stay reserved.
	f.record(t, f.agent, catalog.Report{Servers: []catalog.ReportedServer{{Reference: "https://zapier.com/other/mcp", Transport: "http", Origin: "agent"}}})
	if _, err := f.cat.GetServer(ctx, mustServerID(t, f, "zapier-3")); err != nil {
		t.Errorf("a new server did not take the next free key: %v", err)
	}
}

// Entries that were all approved merge into a new discovered entry, enabled
// for no agent: a merge never approves or enables anything.
func TestApprovedEntriesThatBecomeOneMergeIntoANewDiscoveredEntry(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	for i, secret := range []string{secretA, secretB} {
		agent := []uuid.UUID{f.agent, f.other}[i]
		r := zapier(secret, "search")
		r.Models = []catalog.ReportedModel{{Provider: "openai", Endpoint: "https://gateway.example.net/k/" + secret + "/v1", Name: "gpt-4o"}}
		f.record(t, agent, r)
		f.store(t, zapierTool("search", secret))
		key := []string{"zapier", "zapier-2"}[i]
		tool := f.tool(t, key+"/search")
		server := f.server(t, key)
		if _, err := f.cat.ApproveServer(ctx, f.adam, server.ID, server.Version, []catalog.ToolApproval{
			{Tool: tool.ID, Definition: sha(string(zapierTool("search", secret))), Classification: catalog.Classification{ReadOnly: true}},
		}); err != nil {
			t.Fatal(err)
		}
		model := f.model(t, []string{"gateway-example/gpt-4o", "gateway-example/gpt-4o-2"}[i])
		if _, err := f.cat.ApproveModel(ctx, f.adam, model.ID, model.Version, ""); err != nil {
			t.Fatal(err)
		}
	}
	f.enable(t, olivia, f.agent, toolOf(f.tool(t, "zapier/search")))
	f.rules(t, zapierRules)
	f.runRedaction(t)

	servers, _, err := f.cat.ListServers(ctx, catalog.ServerFilter{}, "", 10)
	if err != nil || len(servers) != 1 || servers[0].Key != "zapier-3" || servers[0].Status != "discovered" {
		t.Fatalf("servers %+v %v", servers, err)
	}
	if tool := f.tool(t, "zapier-3/search"); tool.Status != "discovered" || tool.Definition != "" {
		t.Errorf("the tool that the merge added %+v", tool)
	}
	models, _, err := f.cat.ListModels(ctx, catalog.ModelFilter{}, "", 10)
	if err != nil || len(models) != 1 || models[0].Key != "gateway-example/gpt-4o-3" || models[0].Status != "discovered" {
		t.Fatalf("models %+v %v", models, err)
	}
	if enabled := f.listed(t, f.agent, "", new(true), 10); len(enabled) != 0 {
		t.Errorf("the merge left enabled %v", refsOf(enabled))
	}
	discovered := 0
	for _, e := range f.redactedEntries(t, 2) {
		if e.Discovered {
			discovered++
		}
	}
	if discovered != 3 {
		t.Errorf("%d entries made by the merge, want the server, its tool and the model", discovered)
	}
}

// A declaration's document is redacted again with the rules, and keeps its
// version.
func TestTheJobRedactsTheDocumentsOfDeclarations(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	opts := f.opts
	opts.Agents = covered{f.opts.Agents, "C0"}
	if _, err := catalog.New(opts).DeclareTooling(ctx, olivia, f.agent, 0, catalog.Declaration{
		Servers: []catalog.DeclaredServer{{Reference: "https://mcp.zapier.com/s/" + secretA + "/mcp", Transport: "http"}},
	}); err != nil {
		t.Fatal(err)
	}
	f.rules(t, zapierRules)
	f.runRedaction(t)
	d, err := f.cat.DeclaredTooling(ctx, f.agent)
	if err != nil || d.Version != 1 || d.Servers[0].Reference != "https://mcp.zapier.com/s/<redacted>/mcp" || d.Servers[0].Display != d.Servers[0].Reference {
		t.Fatalf("the declaration %+v %v", d, err)
	}
	if strings.Contains(f.databaseText(t), secretA) {
		t.Fatal("a secret stayed in the database")
	}
}

// A pass whose rules changed under it changes nothing, and the next run
// applies the new rules.
func TestThePassStartsAgainWhenTheRulesChange(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.runRedaction(t)
	f.record(t, f.agent, zapier(secretA))
	f.rules(t, zapierRules)
	if err := f.cat.ApplyRules(ctx, 1, []byte(zapierRules)); !errors.Is(err, catalog.ErrRulesChanged) {
		t.Fatalf("a pass with rules that changed: %v", err)
	}
	if s := f.server(t, "zapier"); strings.Contains(s.Reference, "<redacted>") {
		t.Fatal("a pass whose rules changed changed the catalog")
	}
	f.runRedaction(t)
	if s := f.server(t, "zapier"); !strings.Contains(s.Reference, "<redacted>") {
		t.Fatal("the next run did not apply the rules")
	}
}

// The job waits for no lock that a halt or a block holds: an agent's row or
// its governance state, the fleet state, the version counter, the selector
// halts' lock, or the key-share lock that a row referencing an entry takes.
func TestTheRedactionJobWaitsForNoHaltLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.runRedaction(t)
	f.record(t, f.agent, zapier(secretA))
	f.record(t, f.other, zapier(secretB))
	f.rules(t, zapierRules)
	server := mustServerID(t, f, "zapier")
	f.holding(t,
		"SELECT 1 FROM whitetower.agents FOR NO KEY UPDATE",
		"SELECT 1 FROM whitetower.governance_state FOR NO KEY UPDATE",
		"SELECT 1 FROM whitetower.fleet_state FOR UPDATE",
		"SELECT whitetower.next_governance_version()",
		"SELECT pg_advisory_xact_lock("+strconv.FormatInt(govstate.SelectorHaltsLock, 10)+")",
		`INSERT INTO whitetower.catalog_tools (id, key, kind, name, server_id, first_agent_id, first_seen_at, last_seen_at)
			VALUES (gen_random_uuid(), 'zapier/held', 'mcp', 'held', '`+server.String()+`', '`+f.agent.String()+`', now(), now())`,
	)
	if err := f.impatient(t).RedactionJob().Run(ctx); err != nil {
		t.Fatalf("the job while a halt holds its locks: %v", err)
	}
}
