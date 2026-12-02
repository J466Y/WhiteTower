package catalog_test

import (
	"context"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
)

// observation is a row of tooling_observations, as a test reads it.
type observation struct {
	key, origin, digest string
	definition          []byte
	firstSeen, lastSeen time.Time
	current             bool
}

// observations returns what the instance's reports hold for the agent, by
// key, current or no longer.
func (f *fixture) observations(t *testing.T, agent, instance uuid.UUID) map[string]observation {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT coalesce(s.key, t.key, m.key), coalesce(o.origin, ''), coalesce(o.digest, ''),
		o.definition_sha256, o.first_seen_at, o.last_seen_at, o.ended_at IS NULL
		FROM whitetower.tooling_observations o
		LEFT JOIN whitetower.catalog_servers s ON s.id = o.server_id
		LEFT JOIN whitetower.catalog_tools t ON t.id = o.tool_id
		LEFT JOIN whitetower.catalog_models m ON m.id = o.model_id
		WHERE o.agent_id = $1 AND o.instance_id = $2`, agent, instance)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := map[string]observation{}
	for rows.Next() {
		var o observation
		if err := rows.Scan(&o.key, &o.origin, &o.digest, &o.definition, &o.firstSeen, &o.lastSeen, &o.current); err != nil {
			t.Fatal(err)
		}
		found[o.key] = o
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

func TestAReportReplacesItsInstancesObservations(t *testing.T) {
	f := setup(t)
	f.record(t, f.agent, fullReport())
	got := f.observations(t, f.agent, f.caller.Instance)
	if len(got) != 8 {
		t.Fatalf("observations %+v", got)
	}
	for _, o := range got {
		if !o.current || !o.firstSeen.Equal(epoch) || !o.lastSeen.Equal(epoch) {
			t.Errorf("observation %+v", o)
		}
	}
	if o := got["provider.openai/web_search"]; o.origin != "provider" || o.definition != nil {
		t.Errorf("the built-in tool %+v", o)
	}
	if o := got["agent/send_email"]; o.origin != "agent" || hexOf(o.definition) != sha("definition S") {
		t.Errorf("the agent's own tool %+v", o)
	}
	if o := got["gpu-01/llama3.1-8b"]; o.digest != "46e0c10c" {
		t.Errorf("the model %+v", o)
	}
	if o := got["githubcopilot"]; o.origin != "" || o.definition != nil || o.digest != "" {
		t.Errorf("the server %+v", o)
	}
	observed := f.events(t, "whitetower.tooling.observed.v1")
	if len(observed) != 1 {
		t.Fatalf("%d observed events", len(observed))
	}
	if e := observed[0]; e.Subject != f.agent.String() || e.Data.InstanceID != f.caller.Instance.String() ||
		e.Data.Actor["type"] != "system" || len(e.Data.Added) != 8 || len(e.Data.Removed) != 0 || !e.Data.Added[0].Discovered {
		t.Fatalf("the observed event %s", e.Canonical)
	}

	// The next report of the instance replaces the previous one: what it
	// leaves out is no longer observed, never deleted, and what changed is
	// recorded, while other instances' observations and other agents' stay.
	other := catalog.ReportCaller{Instance: f.instance(t), Agents: f.caller.Agents}
	r := fullReport()
	r.Agent = f.agent
	if _, err := f.cat.RecordReport(context.Background(), other, r); err != nil {
		t.Fatal(err)
	}
	f.record(t, f.other, fullReport())
	f.clk.Advance(time.Minute)
	next := fullReport()
	next.Tools = slices.Delete(next.Tools, 2, 3)
	next.Tools[2].Definition = sha("definition S 2")
	f.record(t, f.agent, next)
	got = f.observations(t, f.agent, f.caller.Instance)
	if len(got) != 8 || got["provider.openai/web_search"].current || !got["provider.openai/web_search"].lastSeen.Equal(epoch) {
		t.Fatalf("the built-in tool left out: %+v", got["provider.openai/web_search"])
	}
	if o := got["agent/send_email"]; !o.current || hexOf(o.definition) != sha("definition S 2") || !o.firstSeen.Equal(epoch) {
		t.Errorf("the tool whose definition changed %+v", o)
	}
	for _, others := range []map[string]observation{f.observations(t, f.agent, other.Instance), f.observations(t, f.other, f.caller.Instance)} {
		if len(others) != 8 || !others["provider.openai/web_search"].current {
			t.Errorf("the observations of another instance or agent changed: %+v", others)
		}
	}
	observed = f.events(t, "whitetower.tooling.observed.v1")
	last := observed[len(observed)-1]
	if last.Subject != f.agent.String() || len(last.Data.Added) != 0 || len(last.Data.Removed) != 1 ||
		last.Data.Removed[0].Key != "provider.openai/web_search" || last.Data.Removed[0].ReferenceSHA256 != sha(`{"provider":"openai","type":"web_search"}`) {
		t.Fatalf("the observed event of the replacing report %s", last.Canonical)
	}
}

// A report that brings nothing new and observes what its instance's previous
// report did is answered from a read: it takes no lock, writes nothing and
// records no event. Last seen times move at most once a minute for entries
// and once an hour for observations.
func TestAReportThatChangesNothingWritesNothing(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.record(t, f.agent, fullReport())
	events := func() int {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM whitetower.audit_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := events()
	// A change of the redaction rules under way would make any writer wait.
	conn, err := f.pool.Connect(ctx, "holder", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, "SELECT 1 FROM whitetower.settings WHERE key = 'catalog.redaction_rules' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(30 * time.Second)
	r := fullReport()
	r.Agent = f.agent
	got, err := f.impatient(t).RecordReport(ctx, f.caller, r)
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatalf("a report that changes nothing: %v", err)
	}
	missing := []string{sha("definition R"), sha("definition S"), sha(`{"name":"create_issue"}`)}
	slices.Sort(missing)
	if got.Recorded != (catalog.Recorded{}) || got.LeftOut != (catalog.Recorded{}) || !slices.Equal(got.MissingDefinitions, missing) {
		t.Errorf("the answer to a report that changes nothing: %+v", got)
	}
	if n := events(); n != before {
		t.Errorf("%d events recorded by a report that changes nothing", n-before)
	}
	if o := f.observations(t, f.agent, f.caller.Instance)["githubcopilot"]; !o.lastSeen.Equal(epoch) {
		t.Errorf("an observation's last seen time moved within the hour: %v", o.lastSeen)
	}

	// After a minute the entries' last seen times move, which takes the
	// writing path, but the observations' stay within the hour, and no event
	// is recorded, since what is observed is the same.
	f.clk.Advance(31 * time.Second)
	f.record(t, f.agent, fullReport())
	if s := f.server(t, "githubcopilot"); !s.Seen.Last.Equal(epoch.Add(61 * time.Second)) {
		t.Errorf("the server's last seen time %v after a minute", s.Seen.Last)
	}
	if o := f.observations(t, f.agent, f.caller.Instance)["githubcopilot"]; !o.lastSeen.Equal(epoch) {
		t.Errorf("an observation's last seen time moved within the hour: %v", o.lastSeen)
	}
	f.clk.Advance(time.Hour)
	f.record(t, f.agent, fullReport())
	if o := f.observations(t, f.agent, f.caller.Instance)["githubcopilot"]; !o.lastSeen.Equal(f.clk.Now()) || !o.firstSeen.Equal(epoch) {
		t.Errorf("an observation after an hour: %+v", o)
	}
	if n := events(); n != before {
		t.Errorf("%d events recorded by reports that changed nothing that is observed", n-before)
	}
}

// A tool that a report names twice, as the tools of two servers that share a
// reference are, keeps one origin and one definition: provider when either
// mention says so, and the lowest of the definitions, the only one that the
// report records.
func TestAToolNamedTwiceKeepsOneOriginAndDefinition(t *testing.T) {
	f := setup(t)
	low, high := sha("definition 1"), sha("definition 2")
	if low > high {
		low, high = high, low
	}
	f.record(t, f.agent, catalog.Report{
		Servers: []catalog.ReportedServer{
			{Reference: "https://mcp.example.net/mcp", Transport: "http", Origin: "agent"},
			{Reference: "https://mcp.example.net/mcp", Transport: "http", Origin: "provider"},
		},
		Tools: []catalog.ReportedTool{
			{Kind: "mcp", Origin: "agent", Server: new(0), Name: "search", Definition: high},
			{Kind: "mcp", Origin: "provider", Server: new(1), Name: "search", Definition: low},
		},
	})
	if o := f.observations(t, f.agent, f.caller.Instance)["example/search"]; o.origin != "provider" || hexOf(o.definition) != low {
		t.Errorf("the observation %+v", o)
	}
	if tool := f.tool(t, "example/search"); !slices.Equal(tool.PendingDefinitions, []string{low}) {
		t.Errorf("the definitions recorded %v", tool.PendingDefinitions)
	}
}

// hexOf returns bytes in lowercase hexadecimal.
func hexOf(b []byte) string {
	return hex.EncodeToString(b)
}
