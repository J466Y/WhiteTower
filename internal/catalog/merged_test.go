package catalog_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
)

// merge merges an entry of a catalog table into another, by their keys, as
// the redaction job does: the merged entry takes the reference of the entry
// it becomes.
func (f *fixture) merge(t *testing.T, table, column, from, into string) error {
	t.Helper()
	return f.exec(t, `UPDATE whitetower.`+table+` m SET merged_into = i.id, merged_at = $3, `+column+` = i.`+column+`
		FROM whitetower.`+table+` i WHERE m.key = $1 AND i.key = $2`, from, into, epoch)
}

// isConflict reports whether err is a refusal of the catalog because of the
// state of what it names.
func isConflict(err error) bool {
	var r *catalog.Refusal
	return errors.As(err, &r) && r.Kind == catalog.Conflict
}

// The database keeps a merged entry merged: it is never approved, declined,
// unmerged or merged again, it is merged only into a discovered entry, and
// nothing merged is ever enabled.
func TestTheDatabaseKeepsMergedEntriesMerged(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	dave := f.person(t, "Dave Delegate", "advisory")
	issue := f.tool(t, "githubcopilot/create_issue")
	request, err := f.cat.RequestTooling(ctx, dave, f.agent, toolOf(issue), "Needed.")
	if err != nil {
		t.Fatal(err)
	}

	// An approved server, with its approved tool, merged into a discovered
	// one: what is merged stays as history.
	if err := f.merge(t, "catalog_servers", "reference", "githubcopilot", "acme-files"); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, sql string }{
		{"a merged server approved again", `UPDATE whitetower.catalog_servers SET approved_at = now() WHERE key = 'githubcopilot'`},
		{"a merged server unmerged", `UPDATE whitetower.catalog_servers SET merged_into = NULL, merged_at = NULL WHERE key = 'githubcopilot'`},
		{"a merged server merged again", `UPDATE whitetower.catalog_servers SET merged_at = merged_at + interval '1 day' WHERE key = 'githubcopilot'`},
		{"a merged server declined", `UPDATE whitetower.catalog_servers SET declined_by = approved_by, declined_at = now(), decline_reason = 'No.' WHERE key = 'githubcopilot'`},
		{"an entry added merged", `INSERT INTO whitetower.catalog_models (id, key, provider, endpoint, name, first_agent_id, first_seen_at, last_seen_at, merged_into, merged_at)
			SELECT gen_random_uuid(), 'x/y', 'ollama', 'http://x/', 'y', first_agent_id, now(), now(), id, now() FROM whitetower.catalog_models WHERE key = 'openai/gpt-4o'`},
	} {
		refusedByTheDatabase(t, f, tt.name, tt.sql)
	}
	// An entry is merged only into a discovered entry that is not merged.
	refusedByTheDatabase(t, f, "a model merged into an approved one",
		`UPDATE whitetower.catalog_models m SET merged_into = i.id, merged_at = now(), endpoint = i.endpoint
		FROM whitetower.catalog_models i WHERE m.key = 'gpu-01/llama3.1-8b' AND i.key = 'openai/gpt-4o'`)
	if err := f.merge(t, "catalog_servers", "reference", "acme-files", "githubcopilot"); err == nil {
		t.Error("a server merged into a merged one")
	}

	// The approval of a request made before the merge is refused, and the
	// database refuses to enable a tool of a merged server, even from an
	// approved request.
	if _, err := f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, request.ID, ""); !isConflict(err) {
		t.Fatalf("approving a request for a tool of a merged server: %v", err)
	}
	if err := f.exec(t, `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`,
		request.ID, uuid.MustParse(f.adam.ID)); err != nil {
		t.Fatal(err)
	}
	refusedByTheDatabase(t, f, "a tool of a merged server enabled",
		`INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
		uuid.New(), f.agent, issue.ID, request.ID)
}

// A merged entry is history: the catalog no longer lists it, counts it as
// waiting for review, decides on it or enables it.
func TestAMergedEntryIsNeitherListedNorDecidedNorRequested(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	gh := mustServerID(t, f, "githubcopilot")
	issue := f.tool(t, "githubcopilot/create_issue")
	if err := f.merge(t, "catalog_servers", "reference", "githubcopilot", "acme-files"); err != nil {
		t.Fatal(err)
	}
	if err := f.merge(t, "catalog_models", "endpoint", "openai/gpt-4o", "gpu-01/llama3.1-8b"); err != nil {
		t.Fatal(err)
	}
	// The catalog lists the entries that are not merged only.
	servers, _, err := f.cat.ListServers(ctx, catalog.ServerFilter{}, "", 50)
	if err != nil || len(servers) != 1 || servers[0].Key != "acme-files" {
		t.Fatalf("servers %+v %v", servers, err)
	}
	if _, err := f.cat.GetServer(ctx, gh); !isRefusal(err, catalog.NotFound) {
		t.Errorf("reading a merged server: %v", err)
	}
	models, _, err := f.cat.ListModels(ctx, catalog.ModelFilter{}, "", 50)
	if err != nil || len(models) != 1 || models[0].Key != "gpu-01/llama3.1-8b" {
		t.Fatalf("models %+v %v", models, err)
	}

	// Decisions and requests on what is merged are refused.
	if _, err := f.cat.ApproveServer(ctx, f.adam, gh, 2, nil); !isConflict(err) {
		t.Errorf("approving a merged server: %v", err)
	}
	if _, err := f.cat.DeclineServer(ctx, f.adam, gh, 2, "No."); !isConflict(err) {
		t.Errorf("declining a merged server: %v", err)
	}
	if _, err := f.cat.ApproveTool(ctx, f.adam, issue.ID, issue.Version, catalog.ToolApproval{Definition: issue.Definition}); !isConflict(err) {
		t.Errorf("approving a tool of a merged server: %v", err)
	}
	if _, err := f.cat.RequestTooling(ctx, f.adam, f.agent, toolOf(issue), "Needed."); !isConflict(err) {
		t.Errorf("requesting a tool of a merged server: %v", err)
	}
	if _, err := f.cat.RequestTooling(ctx, f.adam, f.agent, catalog.EntrySelector{Type: "server", ID: gh}, "Needed."); !isConflict(err) {
		t.Errorf("requesting a merged server: %v", err)
	}
	gpt := f.modelRow(t, "openai/gpt-4o")
	if _, err := f.cat.RequestTooling(ctx, f.adam, f.agent, catalog.EntrySelector{Type: "model", ID: gpt}, "Needed."); !isConflict(err) {
		t.Errorf("requesting a merged model: %v", err)
	}
	if _, err := f.cat.ApproveModel(ctx, f.adam, gpt, 2, ""); !isConflict(err) {
		t.Errorf("approving a merged model: %v", err)
	}

	// What waits for review of the merged entries no longer counts.
	if got, err := f.cat.DeclinePendingFrom(ctx, f.adam, f.agent, "Not needed."); err != nil || got.Servers != 1 || got.Models != 1 {
		t.Errorf("declined %+v %v, want the server and the model that are not merged", got, err)
	}
}

// modelRow returns the ID of a model by its key, merged or not.
func (f *fixture) modelRow(t *testing.T, key string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.pool.QueryRow(context.Background(), `SELECT id FROM whitetower.catalog_models WHERE key = $1`, key).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// isRefusal reports whether err is a refusal of the catalog of the kind given.
func isRefusal(err error, kind catalog.RefusalKind) bool {
	var r *catalog.Refusal
	return errors.As(err, &r) && r.Kind == kind
}

// A reference is no key column, since only a partial unique index covers it:
// rewriting one waits for no foreign key's key-share lock, such as that of a
// row inserted under the governance version counter (the design of the halt
// path, section 2).
func TestRewritingAReferenceWaitsForNoForeignKey(t *testing.T) {
	f := setup(t)
	f.record(t, f.agent, fullReport())
	server := mustServerID(t, f, "acme-files")
	// A transaction that inserts a row referencing the server holds a
	// key-share lock on it until it ends.
	f.holding(t, `INSERT INTO whitetower.catalog_tools (id, key, kind, name, server_id, first_agent_id, first_seen_at, last_seen_at)
		VALUES (gen_random_uuid(), 'acme-files/held', 'mcp', 'held', '`+server.String()+`', '`+f.agent.String()+`', now(), now())`)
	impatient := f.impatientPool(t)
	if _, err := impatient.Exec(context.Background(), `UPDATE whitetower.catalog_servers SET reference = 'stdio:["rewritten"]' WHERE id = $1`, server); err != nil {
		t.Fatalf("rewriting a reference waited for a foreign key: %v", err)
	}
}
