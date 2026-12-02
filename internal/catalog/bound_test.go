package catalog_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
)

// bound sets catalog.pending_entries_per_agent.
func (f *fixture) bound(t *testing.T, value string) {
	t.Helper()
	if err := f.exec(t, `UPDATE whitetower.settings SET value = $1 WHERE key = 'catalog.pending_entries_per_agent'`, value); err != nil {
		t.Fatal(err)
	}
}

// awaitLockWait waits until a session of the test's database waits for a
// lock.
func (f *fixture) awaitLockWait(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var n int
		if err := f.pool.QueryRow(context.Background(),
			`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no session waits for a lock")
		}
	}
}

// withExtra returns a declaration with one more of the agent's own tools,
// agent/extra.
func withExtra(d catalog.Declaration) catalog.Declaration {
	d.Tools = append(append([]catalog.DeclaredTool{}, d.Tools...), catalog.DeclaredTool{Kind: "function", Name: "extra"})
	return d
}

// What the agent's reports and declarations brought that waits for review is
// bounded by catalog.pending_entries_per_agent (DC-10, T-74): a declaration
// that would go beyond it is refused, and records nothing.
func TestADeclarationStaysWithinTheBoundOnWhatWaitsForReview(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	f.bound(t, `{"servers": 1, "tools": 3, "models": 1, "definitions": 1, "digests": 1}`)
	// One server, three tools and one model: at the bound.
	first, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 0, declaration())
	if err != nil || first.Version != 1 {
		t.Fatalf("a declaration at the bound: %+v %v", first, err)
	}
	// One more tool would be beyond it: refused, and nothing is recorded.
	_, err = f.cat.DeclareTooling(ctx, olivia, f.agent, 1, withExtra(declaration()))
	refused(t, err, catalog.Conflict)
	if got, err := f.cat.DeclaredTooling(ctx, f.agent); err != nil || got.Version != 1 || len(got.Tools) != 3 {
		t.Fatalf("the declaration after the refusal: %+v %v", got, err)
	}
	if tools, _, err := f.cat.ListTools(ctx, catalog.ToolFilter{Filter: catalog.Filter{Key: "agent/extra"}}, nil, 10); err != nil || len(tools) != 0 {
		t.Fatalf("the refused declaration added %+v %v", tools, err)
	}
	if n := len(f.events(t, "whitetower.tooling.observed.v1")); n != 1 {
		t.Fatalf("%d observed events, want 1", n)
	}
	if all, _ := f.reviewItems(t, uuid.Nil); all != 5 {
		t.Fatalf("%d review items, want 5", all)
	}
	// A declaration that brings nothing new stays within the bound, even
	// one that the setting has since lowered below what waits.
	f.bound(t, `{"servers": 1, "tools": 1, "models": 1, "definitions": 1, "digests": 1}`)
	fewer := declaration()
	fewer.Tools = fewer.Tools[:2]
	if got, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 1, fewer); err != nil || got.Version != 2 {
		t.Fatalf("a declaration that brings nothing new: %+v %v", got, err)
	}
	// Once reviewers decide what waits, there is room again.
	f.bound(t, `{"servers": 1, "tools": 3, "models": 1, "definitions": 1, "digests": 1}`)
	if _, err := f.cat.DeclinePendingFrom(ctx, f.adam, f.agent, "Not used."); err != nil {
		t.Fatal(err)
	}
	if got, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 2, withExtra(declaration())); err != nil || got.Version != 3 {
		t.Fatalf("a declaration once what waited was declined: %+v %v", got, err)
	}
	// What the agent's reports brought counts too.
	f.record(t, f.agent, catalog.Report{Models: []catalog.ReportedModel{{Provider: "ollama", Endpoint: "http://gpu-01.internal:11434/", Name: "llama3.1:8b"}}})
	more := withExtra(declaration())
	more.Models = append(more.Models, catalog.DeclaredModel{Provider: "mistral", Endpoint: "https://api.mistral.ai/v1", Name: "mistral-large"})
	_, err = f.cat.DeclareTooling(ctx, olivia, f.agent, 3, more)
	refused(t, err, catalog.Conflict)
}

// The bound is counted again under the declaration's lock, since a
// concurrent change may have brought entries after the count made before it.
func TestTheBoundIsCountedAgainUnderTheDeclarationsLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	f.bound(t, `{"servers": 1, "tools": 4, "models": 1, "definitions": 1, "digests": 1}`)
	if _, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 0, declaration()); err != nil {
		t.Fatal(err)
	}
	conn, err := f.pool.Connect(ctx, "holder", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `SELECT 1 FROM whitetower.tooling_declarations WHERE agent_id = $1 FOR UPDATE`, f.agent); err != nil {
		t.Fatal(err)
	}
	// The declaration counts four tools within the bound, then waits for the
	// declaration's lock, while another tool of the agent comes to wait for
	// review. A report would wait for the agent's lock, which the declaration
	// holds by then, so the tool is added as a change that committed between
	// the count and the lock would add it.
	done := make(chan error, 1)
	go func() {
		_, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 1, withExtra(declaration()))
		done <- err
	}()
	f.awaitLockWait(t)
	if err := f.exec(t, `INSERT INTO whitetower.catalog_tools (id, key, kind, name, agent_id, first_agent_id, first_seen_at, last_seen_at)
		VALUES (gen_random_uuid(), 'agent/reported', 'function', 'reported', $1, $1, now(), now())`, f.agent); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	refused(t, <-done, catalog.Conflict)
	if got, err := f.cat.DeclaredTooling(ctx, f.agent); err != nil || got.Version != 1 {
		t.Fatalf("the declaration after the refusal: %+v %v", got, err)
	}
}

// A setting outside its rules fails a declaration: no default stands in for
// it.
func TestABrokenBoundFailsADeclaration(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	for _, value := range []string{
		`{"servers": 0, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}`,
		`{"servers": 2561, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}`,
		`{"servers": 1.5, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}`,
		`{"tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}`,
		`{"Servers": 256, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}`,
		`{"servers": 256, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096, "agents": 1}`,
		`[256, 4096, 256]`,
	} {
		f.bound(t, value)
		_, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 0, declaration())
		if _, ok := errors.AsType[*catalog.Refusal](err); err == nil || ok {
			t.Errorf("the setting %s: got %v, want a failure", value, err)
		}
	}
	if n := len(f.events(t, "whitetower.tooling.observed.v1")); n != 0 {
		t.Fatalf("%d observed events", n)
	}
	f.bound(t, `{"servers": 2560, "tools": 40960, "models": 2560, "definitions": 40960, "digests": 40960}`)
	if got, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 0, declaration()); err != nil || got.Version != 1 {
		t.Fatalf("the largest bound: %+v %v", got, err)
	}
}

// A declaration beyond the bound is refused before it takes any lock.
func TestADeclarationBeyondTheBoundTakesNoLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	f.bound(t, `{"servers": 1, "tools": 3, "models": 1, "definitions": 1, "digests": 1}`)
	if _, err := f.cat.DeclareTooling(ctx, olivia, f.agent, 0, declaration()); err != nil {
		t.Fatal(err)
	}
	impatient := f.impatient(t)
	f.holding(t, "SELECT 1 FROM whitetower.tooling_declarations FOR UPDATE")
	_, err := impatient.DeclareTooling(ctx, olivia, f.agent, 1, withExtra(declaration()))
	refused(t, err, catalog.Conflict)
}
