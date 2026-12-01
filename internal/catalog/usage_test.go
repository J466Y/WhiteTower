package catalog_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// usage returns the use of enabled tooling on the fixture's database and
// clock, which logs into the buffer given.
func (f *fixture) usage(logs *bytes.Buffer) *catalog.Usage {
	return catalog.NewUsage(catalog.UsageOptions{DB: f.pool, Clock: f.clk, Logger: slog.New(slog.NewTextHandler(logs, nil))})
}

// seal appends an enforcement point's event about the agent to the audit
// log, sealed, as ingestion and the sealer would: of the type given, with the
// action and the outcome that the audit log indexes, and the data given as
// JSON.
func (f *fixture) seal(t *testing.T, agent uuid.UUID, typ, action, outcome, data string) {
	t.Helper()
	canonical := fmt.Sprintf(`{"data":%s,"type":%q}`, data, typ)
	f.sealBytes(t, agent, typ, action, outcome, []byte(canonical))
}

// sealBytes is seal with the event's canonical bytes, and returns its audit
// ID.
func (f *fixture) sealBytes(t *testing.T, agent uuid.UUID, typ, action, outcome string, canonical []byte) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id := uuid.New()
	var ingested time.Time
	if err := f.pool.QueryRow(ctx, `INSERT INTO whitetower.audit_events (id, source, event_id, type, event_time, subject_agent_id, actor_type, actor_id, action, outcome, canonical)
		VALUES ($1, $2, $3, $4, now(), $5, 'agent', $6, $7, $8, $9) RETURNING ingested_at`,
		id, "/agents/"+agent.String()+"/ep/b7e2", id.String(), typ, agent, agent.String(), action, outcome, canonical).Scan(&ingested); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `INSERT INTO whitetower.audit_leaves (leaf_index, audit_id, ingested_at, leaf_hash)
		SELECT coalesce(max(leaf_index), -1) + 1, $1, $2, sha256(convert_to($3, 'UTF8')) FROM whitetower.audit_leaves`, id, ingested, id.String()); err != nil {
		t.Fatal(err)
	}
	return id
}

// sealOthers appends n sealed events that record no use of tooling.
func (f *fixture) sealOthers(t *testing.T, n int) {
	t.Helper()
	if err := f.exec(t, `WITH e AS (
		  INSERT INTO whitetower.audit_events (id, source, event_id, type, event_time, actor_type, action, canonical)
		  SELECT gen_random_uuid(), '/core', g::text, 'whitetower.agent.updated.v1', now(), 'system', 'agent.updated', convert_to('{}', 'UTF8')
		  FROM generate_series(1, $1) AS g
		  RETURNING id, ingested_at
		), base AS (SELECT coalesce(max(leaf_index), -1) AS last FROM whitetower.audit_leaves)
		INSERT INTO whitetower.audit_leaves (leaf_index, audit_id, ingested_at, leaf_hash)
		SELECT base.last + row_number() OVER (ORDER BY e.id), e.id, e.ingested_at, sha256(convert_to(e.id::text, 'UTF8'))
		FROM e, base`, n); err != nil {
		t.Fatal(err)
	}
}

// allowed is the data of an allowed decision on a call of a tool or a model.
func allowed(action, resourceType, key string) string {
	return fmt.Sprintf(`{"action":%q,"decision":"allow","origin":"agent","reason":"policy.permit","resource":{"id":%q,"type":%q}}`, action, key, resourceType)
}

// lastUsed returns when the agent last used the entry, as its latest row
// records it.
func (f *fixture) lastUsed(t *testing.T, agent, entry uuid.UUID) *time.Time {
	t.Helper()
	var at *time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT last_used_at FROM whitetower.agent_tooling
		WHERE agent_id = $1 AND (tool_id = $2 OR model_id = $2) ORDER BY id DESC LIMIT 1`, agent, entry).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// readUpTo returns the leaf that the job reached.
func (f *fixture) readUpTo(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.pool.QueryRow(context.Background(), `SELECT read_up_to FROM whitetower.job_state WHERE name = 'tooling-last-used'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// at reports whether a time is the one wanted.
func at(got *time.Time, want time.Time) bool { return got != nil && got.Equal(want) }

func TestTheJobKeepsWhenEachEnabledEntryWasLastUsed(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	issue, web := f.tool(t, "githubcopilot/create_issue"), f.tool(t, "provider.openai/web_search")
	gpt := catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}
	for _, e := range []catalog.EntrySelector{toolOf(issue), toolOf(web), gpt} {
		f.enable(t, olivia, f.agent, e)
	}
	var logs bytes.Buffer
	job := f.usage(&logs).Job()
	if job.Name != "tooling-last-used" {
		t.Fatalf("the job is named %q", job.Name)
	}
	f.seal(t, f.agent, "whitetower.decision.made.v1", "tool.invoke", "allow", allowed("tool.invoke", "tool", issue.Key))
	// What records no use: a denial, an exposure, a call the agent ran
	// itself, which its decision records, and a use by an agent for which
	// the entry is not enabled.
	f.seal(t, f.agent, "whitetower.decision.made.v1", "tool.invoke", "deny", strings.Replace(allowed("tool.invoke", "tool", web.Key), "allow", "deny", 1))
	f.seal(t, f.agent, "whitetower.decision.made.v1", "tool.expose", "allow", allowed("tool.expose", "tool", web.Key))
	f.seal(t, f.agent, "whitetower.action.executed.v1", "tool.invoke", "success",
		fmt.Sprintf(`{"action":"tool.invoke","origin":"agent","outcome":"succeeded","resource":{"id":%q,"type":"tool"}}`, web.Key))
	f.seal(t, f.other, "whitetower.decision.made.v1", "model.invoke", "allow", allowed("model.invoke", "model", "openai/gpt-4o"))
	// An event that does not parse is passed over, and the job goes on.
	broken := f.sealBytes(t, f.agent, "whitetower.decision.made.v1", "model.invoke", "allow", []byte("not JSON"))
	f.clk.Advance(time.Hour)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.lastUsed(t, f.agent, issue.ID); !at(got, epoch.Add(time.Hour)) {
		t.Errorf("create_issue last used %v", got)
	}
	if got, gotModel := f.lastUsed(t, f.agent, web.ID), f.lastUsed(t, f.agent, gpt.ID); got != nil || gotModel != nil {
		t.Errorf("unused entries were marked used: %v %v", got, gotModel)
	}
	if !strings.Contains(logs.String(), broken.String()) {
		t.Errorf("the event passed over is not logged: %s", logs.String())
	}
	if n := f.readUpTo(t); n != 5 {
		t.Errorf("the job reached leaf %d, want 5", n)
	}

	// A provider-run call, which no decision preceded, records a use too.
	f.seal(t, f.agent, "whitetower.action.executed.v1", "tool.invoke", "success",
		fmt.Sprintf(`{"action":"tool.invoke","origin":"provider","outcome":"succeeded","resource":{"id":%q,"type":"tool"}}`, web.Key))
	f.seal(t, f.agent, "whitetower.decision.made.v1", "model.invoke", "allow", allowed("model.invoke", "model", "openai/gpt-4o"))
	f.seal(t, f.agent, "whitetower.decision.made.v1", "model.invoke", "allow", allowed("model.invoke", "model", "openai/gpt-4o"))
	f.clk.Advance(time.Hour)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !at(f.lastUsed(t, f.agent, web.ID), epoch.Add(2*time.Hour)) || !at(f.lastUsed(t, f.agent, gpt.ID), epoch.Add(2*time.Hour)) ||
		!at(f.lastUsed(t, f.agent, issue.ID), epoch.Add(time.Hour)) {
		t.Errorf("after the second run: %v %v %v", f.lastUsed(t, f.agent, web.ID), f.lastUsed(t, f.agent, gpt.ID), f.lastUsed(t, f.agent, issue.ID))
	}

	// A run without new leaves changes nothing, and a disabled entry keeps
	// its last use.
	if _, err := f.cat.DisableTooling(ctx, olivia, f.agent, []catalog.EntrySelector{gpt}, "Restricted."); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(time.Hour)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	f.seal(t, f.agent, "whitetower.decision.made.v1", "model.invoke", "allow", allowed("model.invoke", "model", "openai/gpt-4o"))
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.lastUsed(t, f.agent, gpt.ID); !at(got, epoch.Add(2*time.Hour)) {
		t.Errorf("the disabled model last used %v", got)
	}
	if n := f.readUpTo(t); n != 9 {
		t.Errorf("the job reached leaf %d, want 9", n)
	}
}

// The job reads the audit log a batch at a time, each in a short transaction,
// and goes on from the leaf it reached.
func TestTheJobReadsTheAuditLogInBatchesFromWhereItStopped(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	issue := f.tool(t, "githubcopilot/create_issue")
	f.enable(t, olivia, f.agent, toolOf(issue))
	f.sealOthers(t, 12000)
	f.seal(t, f.agent, "whitetower.decision.made.v1", "tool.invoke", "allow", allowed("tool.invoke", "tool", issue.Key))
	job := f.usage(&bytes.Buffer{}).Job()
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !at(f.lastUsed(t, f.agent, issue.ID), epoch) || f.readUpTo(t) != 12000 {
		t.Fatalf("after 12001 leaves: used %v, reached %d", f.lastUsed(t, f.agent, issue.ID), f.readUpTo(t))
	}
	f.sealOthers(t, 10)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.readUpTo(t); n != 12010 {
		t.Fatalf("the job reached leaf %d, want 12010", n)
	}
}

func TestReviewsListTheEnabledToolingUnusedForTheSetPeriod(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	issue := f.tool(t, "githubcopilot/create_issue")
	gpt := catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}
	f.enable(t, olivia, f.agent, toolOf(issue))
	f.enable(t, olivia, f.agent, gpt)
	usage := f.usage(&bytes.Buffer{})
	unused := func() ([]inventory.UnusedTool, error) {
		var got []inventory.UnusedTool
		err := f.pool.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
			var err error
			got, err = usage.Unused(ctx, tx, f.agent)
			return err
		})
		return got, err
	}
	day := 24 * time.Hour
	// Within 90 days of their enablement, nothing is unused.
	f.clk.Advance(90*day - time.Second)
	if got, err := unused(); err != nil || len(got) != 0 {
		t.Fatalf("within the period: %+v %v", got, err)
	}
	f.clk.Advance(2 * time.Second)
	got, err := unused()
	if err != nil || len(got) != 2 || got[0] != (inventory.UnusedTool{Key: "openai/gpt-4o", Kind: "model"}) ||
		got[1].Key != issue.Key || got[1].Kind != "tool" || got[1].LastUsedAt != nil {
		t.Fatalf("after the period: %+v %v", got, err)
	}
	// A use takes the tool off the list for another period.
	f.seal(t, f.agent, "whitetower.decision.made.v1", "tool.invoke", "allow", allowed("tool.invoke", "tool", issue.Key))
	if err := usage.Job().Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := unused(); err != nil || len(got) != 1 || got[0].Kind != "model" {
		t.Fatalf("after the tool's use: %+v %v", got, err)
	}
	used := f.clk.Now()
	f.clk.Advance(90*day + time.Second)
	if got, err := unused(); err != nil || len(got) != 2 || !at(got[1].LastUsedAt, used) {
		t.Fatalf("a period after the tool's use: %+v %v", got, err)
	}
	// A disabled entry is no candidate, and the setting decides the period.
	if _, err := f.cat.DisableTooling(ctx, olivia, f.agent, []catalog.EntrySelector{gpt}, "Unused."); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `UPDATE whitetower.settings SET value = '365' WHERE key = 'lifecycle.review_unused_tooling_days'`); err != nil {
		t.Fatal(err)
	}
	if got, err := unused(); err != nil || len(got) != 0 {
		t.Fatalf("with a longer period: %+v %v", got, err)
	}
	// A setting outside its rules fails the read: no default stands in.
	for _, value := range []string{`0`, `731`, `"90"`, `null`} {
		if err := f.exec(t, `UPDATE whitetower.settings SET value = $1 WHERE key = 'lifecycle.review_unused_tooling_days'`, value); err != nil {
			t.Fatal(err)
		}
		if _, err := unused(); err == nil {
			t.Errorf("the setting %s was read", value)
		}
	}
}

// The job takes no lock that a halt waits for, and waits for none: while
// another session holds the agents' rows and their governance state, as a
// halt does, a run goes through.
func TestTheJobWaitsForNoHalt(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	issue := f.tool(t, "githubcopilot/create_issue")
	f.enable(t, olivia, f.agent, toolOf(issue))
	f.seal(t, f.agent, "whitetower.decision.made.v1", "tool.invoke", "allow", allowed("tool.invoke", "tool", issue.Key))
	f.holding(t, "SELECT 1 FROM whitetower.agents FOR NO KEY UPDATE", "SELECT 1 FROM whitetower.governance_state FOR NO KEY UPDATE")
	impatient := catalog.NewUsage(catalog.UsageOptions{DB: f.impatientPool(t), Clock: f.clk, Logger: slog.New(slog.DiscardHandler)})
	if err := impatient.Job().Run(ctx); err != nil {
		t.Fatalf("a run while a halt holds the agents: %v", err)
	}
	if !at(f.lastUsed(t, f.agent, issue.ID), epoch) {
		t.Fatal("the run marked nothing")
	}
}
