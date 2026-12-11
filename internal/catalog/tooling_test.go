package catalog_test

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
)

// instance adds a connected instance of an enforcement point, as plan P1-07
// will register it, and returns its ID.
func (f *fixture) instance(t *testing.T) uuid.UUID {
	t.Helper()
	module, instance := uuid.New(), uuid.New()
	if err := f.exec(t, `INSERT INTO whitetower.modules (id, slug, identity, agents, registered_by, registered_at, updated_at)
		VALUES ($1, $3, 'module', 'bound', $2, $4, $4)`, module, uuid.MustParse(f.adam.ID), "ep-"+module.String()[:8], epoch); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `UPDATE whitetower.modules SET status = 'approved', approved_by = $2, approved_at = $3 WHERE id = $1`,
		module, uuid.MustParse(f.adam.ID), epoch); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `INSERT INTO whitetower.module_instances (id, module_id, instance_key, identity_kind, module_version,
		contract_version, status, lease_ttl_seconds, connected_at, last_seen_at)
		VALUES ($1, $2, 'ep-1', 'module', '1.0.0', 'v1alpha1', 'connected', 60, $3, $3)`, instance, module, epoch); err != nil {
		t.Fatal(err)
	}
	return instance
}

// listed returns every entry of the agent's tooling, of the kind given,
// enabled or not as asked, a page of size at a time.
func (f *fixture) listed(t *testing.T, agent uuid.UUID, entryType string, enabled *bool, size int) []catalog.AgentToolingEntry {
	t.Helper()
	var all []catalog.AgentToolingEntry
	var after *catalog.ToolingPosition
	for {
		entries, more, err := f.cat.AgentTooling(context.Background(), agent, entryType, enabled, after, size)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, entries...)
		if !more {
			return all
		}
		last := entries[len(entries)-1].Entry
		after = &catalog.ToolingPosition{Type: last.Type, Key: last.Key, ID: last.ID}
	}
}

func refsOf(entries []catalog.AgentToolingEntry) []string {
	var r []string
	for _, e := range entries {
		r = append(r, e.Entry.Type+" "+e.Entry.Key)
	}
	return r
}

func TestAnAgentsToolingShowsWhatIsEnabledReportedAndDeclared(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	issue := f.tool(t, "githubcopilot/create_issue")
	gpt := f.model(t, "openai/gpt-4o")
	f.enable(t, olivia, f.agent, toolOf(issue))
	f.enable(t, olivia, f.agent, catalog.EntrySelector{Type: "model", ID: gpt.ID})
	// Olivia declares the built-in tool and the model; the enforcement point
	// that reported fullReport now reports only the server and its tool, with
	// the tool's origin and definition.
	if _, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 0, catalog.Declaration{
		Tools:  []catalog.DeclaredTool{{Kind: "builtin", Name: "web_search", Provider: "openai", Type: "web_search"}},
		Models: []catalog.DeclaredModel{{Provider: "openai", Endpoint: "https://api.openai.com/v1", Name: "gpt-4o"}},
	}); err != nil {
		t.Fatal(err)
	}
	instance := f.caller.Instance
	r := fullReport()
	r.Servers, r.Tools, r.Models = r.Servers[:1], r.Tools[:1], nil
	f.record(t, f.agent, r)

	all := f.listed(t, f.agent, "", nil, 2)
	if got, want := refsOf(all), []string{"server githubcopilot", "tool githubcopilot/create_issue", "tool provider.openai/web_search", "model openai/gpt-4o"}; !slices.Equal(got, want) {
		t.Fatalf("the agent's tooling %v, want %v", got, want)
	}
	server, tool, builtin, model := all[0], all[1], all[2], all[3]
	if !server.Enabled || server.EnabledAt != nil || server.Request != nil || server.Declared ||
		len(server.Observations) != 1 || !server.Observations[0].Current || server.Observations[0].Origin != "" {
		t.Errorf("the server, reported, and enabled through its tool: %+v", server)
	}
	if !tool.Enabled || tool.EnabledAt == nil || tool.Request == nil || tool.Declared || len(tool.Observations) != 1 {
		t.Fatalf("the tool %+v", tool)
	}
	if o := tool.Observations[0]; o.Source != "report" || o.Instance == nil || *o.Instance != instance || o.Origin != "agent" ||
		o.Definition != sha(`{"name":"create_issue"}`) || o.DeclaredBy != nil || !o.Current {
		t.Errorf("the tool's report %+v", o)
	}
	// fullReport's observation of the built-in tool ended with the report
	// that replaced it.
	if builtin.Enabled || !builtin.Declared || builtin.Status != "approved" || len(builtin.Observations) != 2 ||
		builtin.Observations[0].Source != "report" || builtin.Observations[0].Current {
		t.Fatalf("the declared tool %+v", builtin)
	}
	if o := builtin.Observations[1]; o.Source != "declaration" || o.DeclaredBy == nil || o.DeclaredBy.ID != uuid.MustParse(olivia.ID) ||
		o.Instance != nil || o.Origin != "" || !o.Current {
		t.Errorf("the tool's declaration %+v", o)
	}
	if !model.Enabled || !model.Declared {
		t.Errorf("the declared and enabled model %+v", model)
	}

	// The filters, and an entry that stays listed while it is enabled.
	if got := refsOf(f.listed(t, f.agent, "tool", nil, 10)); !slices.Equal(got, []string{"tool githubcopilot/create_issue", "tool provider.openai/web_search"}) {
		t.Errorf("the tools %v", got)
	}
	if got := refsOf(f.listed(t, f.agent, "", new(false), 10)); !slices.Equal(got, []string{"tool provider.openai/web_search"}) {
		t.Errorf("what is not enabled %v", got)
	}
	if _, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 1, catalog.Declaration{}); err != nil {
		t.Fatal(err)
	}
	all = f.listed(t, f.agent, "", nil, 10)
	if got := refsOf(all); !slices.Equal(got, []string{"server githubcopilot", "tool githubcopilot/create_issue", "model openai/gpt-4o"}) {
		t.Fatalf("after the empty declaration %v", got)
	}
	if m := all[2]; m.Declared || len(m.Observations) != 2 || slices.ContainsFunc(m.Observations, func(o catalog.Observation) bool { return o.Current }) {
		t.Errorf("the model no longer reported nor declared %+v", m)
	}
	if _, err := f.cat.DisableTooling(ctx, olivia, f.agent, []catalog.EntrySelector{{Type: "model", ID: gpt.ID}}, "Unused."); err != nil {
		t.Fatal(err)
	}
	if got := refsOf(f.listed(t, f.agent, "", nil, 10)); !slices.Equal(got, []string{"server githubcopilot", "tool githubcopilot/create_issue"}) {
		t.Errorf("after the model's disable %v", got)
	}

	// What the API refuses.
	_, _, err := f.cat.AgentTooling(ctx, uuid.New(), "", nil, nil, 10)
	refused(t, err, catalog.NotFound)
	_, _, err = f.cat.AgentTooling(ctx, f.agent, "agent", nil, nil, 10)
	refused(t, err, catalog.Invalid)
	_, _, err = f.cat.AgentTooling(ctx, f.agent, "", nil, &catalog.ToolingPosition{Type: "agent"}, 10)
	refused(t, err, catalog.Invalid)
	if entries, _, err := f.cat.AgentTooling(ctx, f.other, "", nil, nil, 10); err != nil || len(entries) != 0 {
		t.Errorf("another agent's tooling %+v %v", entries, err)
	}
}
