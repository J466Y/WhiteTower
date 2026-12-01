package catalog_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// covered is the inventory's agents, at the coverage level given.
type covered struct {
	catalog.Agents
	level string
}

func (c covered) Coverage(context.Context, uuid.UUID) (string, error) { return c.level, nil }

// declaration declares a remote server with one tool, an own tool, a
// built-in tool and a model.
func declaration() catalog.Declaration {
	return catalog.Declaration{
		Servers: []catalog.DeclaredServer{{Reference: github, Transport: "http", Name: "github", Display: github}},
		Tools: []catalog.DeclaredTool{
			{Kind: "mcp", Name: "create_issue", Server: new(0)},
			{Kind: "function", Name: "notify"},
			{Kind: "builtin", Name: "web_search", Provider: "openai", Type: "web_search"},
		},
		Models: []catalog.DeclaredModel{{Provider: "openai", Endpoint: "https://api.openai.com/v1", Name: "gpt-4o"}},
	}
}

// keys returns the keys of the entries of an event.
func keys(entries []observedEntry) []string {
	k := []string{}
	for _, e := range entries {
		k = append(k, e.Key)
	}
	return k
}

// declared counts the agent's current declared observations, by whom.
func (f *fixture) declared(t *testing.T, agent uuid.UUID, by auth.Principal) (current, mine int) {
	t.Helper()
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*), count(*) FILTER (WHERE declared_by = $2)
		FROM whitetower.tooling_observations WHERE agent_id = $1 AND declared_by IS NOT NULL AND ended_at IS NULL`,
		agent, uuid.MustParse(by.ID)).Scan(&current, &mine); err != nil {
		t.Fatal(err)
	}
	return current, mine
}

func TestADeclarationRecordsTheToolingOfAnAgentWithoutAnEnforcementPoint(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	empty, err := f.cat.DeclaredTooling(ctx, f.agent)
	if err != nil || empty.Version != 0 || empty.DeclaredBy != nil || len(empty.Servers)+len(empty.Tools)+len(empty.Models) != 0 {
		t.Fatalf("an agent without a declaration: %+v %v", empty, err)
	}
	f.clk.Advance(time.Hour)
	got, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 0, declaration())
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.DeclaredBy == nil || got.DeclaredBy.ID != uuid.MustParse(olivia.ID) || got.DeclaredAt == nil ||
		!got.DeclaredAt.Equal(epoch.Add(time.Hour)) || len(got.Servers) != 1 || got.Servers[0] != declaration().Servers[0] ||
		len(got.Tools) != 3 || *got.Tools[0].Server != 0 || got.Tools[2].Provider != "openai" || len(got.Models) != 1 {
		t.Fatalf("the declaration %+v", got)
	}
	read, err := f.cat.DeclaredTooling(ctx, f.agent)
	if err != nil || read.Version != 1 || len(read.Tools) != 3 {
		t.Fatalf("the declaration read back %+v %v", read, err)
	}

	// What the catalog lacked is a discovered entry, which waits for
	// review: nothing is approved or enabled.
	for _, key := range []string{"githubcopilot/create_issue", "provider.openai/web_search"} {
		if tool := f.tool(t, key); tool.Status != "discovered" || !tool.PendingReview || tool.Seen.FirstAgent != f.agent {
			t.Errorf("the declared tool %s: %+v", key, tool)
		}
	}
	if m := f.model(t, "openai/gpt-4o"); m.Status != "discovered" {
		t.Errorf("the declared model %+v", m)
	}
	if all, _ := f.reviewItems(t, uuid.Nil); all != 5 {
		t.Errorf("%d items in the advisory committee's inbox, want 5", all)
	}
	if n := len(f.events(t, "whitetower.catalog.discovered.v1")); n != 0 {
		t.Errorf("%d catalog.discovered events: that type names a reporting instance", n)
	}
	observed := f.events(t, "whitetower.tooling.observed.v1")
	if len(observed) != 1 || observed[0].Subject != f.agent.String() || observed[0].Data.Actor["type"] != "human" ||
		observed[0].Data.Actor["id"] != olivia.ID || observed[0].Data.DeclarationVersion != 1 || observed[0].Data.InstanceID != "" ||
		!slices.Equal(keys(observed[0].Data.Added), []string{"githubcopilot", "agent/notify", "githubcopilot/create_issue", "provider.openai/web_search", "openai/gpt-4o"}) ||
		len(observed[0].Data.Removed) != 0 {
		t.Fatalf("observed events %+v", observed)
	}
	for _, e := range observed[0].Data.Added {
		if !e.Discovered {
			t.Errorf("the new entry %s is not marked discovered", e.Key)
		}
	}
	if current, mine := f.declared(t, f.agent, olivia); current != 5 || mine != 5 {
		t.Fatalf("%d declared observations, %d by Olivia; want 5 and 5", current, mine)
	}

	// An operator's declaration replaces Olivia's: what it leaves out is no
	// longer declared, and what the catalog has already is not discovered.
	omar := f.person(t, "Omar Operator", "operator")
	next := declaration()
	next.Models = []catalog.DeclaredModel{{Provider: "ollama", Endpoint: "http://gpu-01.internal:11434/", Name: "llama3.1:8b"}}
	next.Tools = next.Tools[:2]
	if got, err = f.cat.DeclareTooling(ctx, omar, f.agent, 1, next); err != nil || got.Version != 2 {
		t.Fatalf("the operator's declaration %+v %v", got, err)
	}
	observed = f.events(t, "whitetower.tooling.observed.v1")
	if len(observed) != 2 || observed[1].Data.DeclarationVersion != 2 || observed[1].Data.Actor["id"] != omar.ID ||
		!slices.Equal(keys(observed[1].Data.Added), []string{"gpu-01/llama3.1-8b"}) || !observed[1].Data.Added[0].Discovered ||
		!slices.Equal(keys(observed[1].Data.Removed), []string{"provider.openai/web_search", "openai/gpt-4o"}) || observed[1].Data.Removed[0].Discovered {
		t.Fatalf("the second observed event %+v", observed)
	}
	if current, mine := f.declared(t, f.agent, omar); current != 4 || mine != 4 {
		t.Fatalf("%d declared observations, %d by Omar; want 4 and 4", current, mine)
	}

	// A declaration that changes nothing keeps its version, one read before
	// another is refused, and an empty one removes everything.
	if got, err = f.cat.DeclareTooling(ctx, omar, f.agent, 2, next); err != nil || got.Version != 2 {
		t.Fatalf("a declaration that changes nothing %+v %v", got, err)
	}
	_, err = f.cat.DeclareTooling(ctx, olivia, f.agent, 1, declaration())
	refused(t, err, catalog.Stale)
	if got, err = f.cat.DeclareTooling(ctx, olivia, f.agent, 2, catalog.Declaration{}); err != nil || got.Version != 3 || len(got.Servers) != 0 {
		t.Fatalf("an empty declaration %+v %v", got, err)
	}
	observed = f.events(t, "whitetower.tooling.observed.v1")
	if len(observed) != 3 || len(observed[2].Data.Added) != 0 || len(observed[2].Data.Removed) != 4 {
		t.Fatalf("the events of the empty declaration %+v", observed)
	}
	if current, _ := f.declared(t, f.agent, olivia); current != 0 {
		t.Fatalf("%d entries still declared", current)
	}
}

func TestADeclarationIsRefusedWithItsReason(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	breakglass, unscoped := f.person(t, "Break glass", "operator"), olivia
	breakglass.IsBreakglass = true
	unscoped.Scopes = []string{string(authz.PermissionCatalogView)}
	malformed := declaration()
	malformed.Servers[0].Reference = `stdio:["npx", "server"]`
	malformed.Servers[0].Transport = "stdio"
	tooMany := catalog.Declaration{Models: make([]catalog.DeclaredModel, catalog.MaxReportModels+1)}
	for i := range tooMany.Models {
		tooMany.Models[i] = declaration().Models[0]
	}
	opts := f.opts
	opts.Agents = covered{Agents: opts.Agents, level: "C2"}
	served := catalog.New(opts)
	for _, tt := range []struct {
		name   string
		cat    *catalog.Catalog
		caller auth.Principal
		agent  uuid.UUID
		d      catalog.Declaration
		kind   catalog.RefusalKind
	}{
		{"a service account", f.cat, f.serviceAccount(t, "operator"), f.agent, declaration(), catalog.Forbidden},
		{"a command line that is not its canonical JSON", f.cat, olivia, f.agent, malformed, catalog.Invalid},
		{"more models than a report holds", f.cat, olivia, f.agent, tooMany, catalog.Invalid},
		{"an agent that does not exist", f.cat, olivia, uuid.New(), declaration(), catalog.NotFound},
		{"an owner of another agent", f.cat, f.person(t, "Bob Owner", "owner"), f.agent, declaration(), catalog.Forbidden},
		{"the advisory committee", f.cat, f.adam, f.agent, declaration(), catalog.Forbidden},
		{"a token without tooling.declare", f.cat, unscoped, f.agent, declaration(), catalog.Forbidden},
		{"a break-glass session", f.cat, breakglass, f.agent, declaration(), catalog.Forbidden},
		{"an agent at coverage C2", served, olivia, f.agent, declaration(), catalog.Conflict},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.cat.DeclareTooling(ctx, tt.caller, tt.agent, 0, tt.d)
			refused(t, err, tt.kind)
		})
	}
	if n := len(f.events(t, "whitetower.tooling.observed.v1")); n != 0 {
		t.Fatalf("%d observed events", n)
	}
	if _, err := f.cat.DeclaredTooling(ctx, uuid.New()); err == nil {
		t.Fatal("the declaration of an agent that does not exist was read")
	}
	opts.Agents = covered{Agents: f.opts.Agents, level: "C1"}
	if got, err := catalog.New(opts).DeclareTooling(ctx, olivia, f.agent, 0, declaration()); err != nil || got.Version != 1 {
		t.Fatalf("an agent at coverage C1: %+v %v", got, err)
	}
}

// tooling.observed events cover reports too, which pull request 3 records:
// with the reporting instance and the system as actor, never a declaration's
// version, and a person's always with one.
func TestTheObservedEventsOfReportsAndDeclarationsFollowTheirSchema(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	entry := map[string]any{"type": "tool", "key": "agent/notify", "reference_sha256": sha(`{"name":"notify"}`)}
	system := map[string]any{"type": "system"}
	for _, tt := range []struct {
		name  string
		data  map[string]any
		valid bool
	}{
		{"a report's", map[string]any{"instance_id": uuid.NewString(), "added": []any{entry}, "removed": []any{}, "actor": system}, true},
		{"a report's without its instance", map[string]any{"added": []any{entry}, "removed": []any{}, "actor": system}, false},
		{"a report's with a declaration's version", map[string]any{
			"instance_id": uuid.NewString(), "declaration_version": 1, "added": []any{}, "removed": []any{entry}, "actor": system,
		}, false},
		{"a declaration's with an instance", map[string]any{
			"instance_id": uuid.NewString(), "declaration_version": 1, "added": []any{}, "removed": []any{}, "actor": map[string]any{"type": "human", "id": f.adam.ID},
		}, false},
		{"a declaration's without its version", map[string]any{"added": []any{}, "removed": []any{}, "actor": map[string]any{"type": "human", "id": f.adam.ID}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := f.pool.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
				return f.opts.Writer.Record(ctx, tx, audit.Event{Type: "whitetower.tooling.observed.v1", Subject: f.agent.String(), Data: tt.data})
			})
			if (err == nil) != tt.valid {
				t.Fatalf("got %v, want valid %v", err, tt.valid)
			}
		})
	}
}
