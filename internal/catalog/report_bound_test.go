package catalog_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/govstate"
)

func TestReportsBeyondTheRateLimitAreRefused(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	opts := f.opts
	opts.ReportLimiter = nil
	limited := catalog.New(opts)
	report := func(caller catalog.ReportCaller, agent uuid.UUID, r catalog.Report) error {
		t.Helper()
		r.Agent = agent
		_, err := limited.RecordReport(ctx, caller, r)
		return err
	}
	tools := catalog.Report{Tools: []catalog.ReportedTool{{Kind: "function", Origin: "agent", Name: "send_email"}}}
	if err := report(f.caller, f.agent, tools); err != nil {
		t.Fatal(err)
	}
	// A second report of the same instance about the same agent within 10
	// seconds is refused before it is read, even a malformed one, with the
	// delay after which another is accepted.
	malformed := catalog.Report{Tools: []catalog.ReportedTool{{Kind: "bogus"}}}
	for _, r := range []catalog.Report{tools, malformed} {
		err := report(f.caller, f.agent, r)
		refusal, ok := errors.AsType[*catalog.Refusal](err)
		if !ok || refusal.Kind != catalog.Exhausted || refusal.RetryAfter <= 0 || refusal.RetryAfter > 10*time.Second {
			t.Fatalf("a second report within 10 seconds: %v", err)
		}
	}
	// Each instance and agent has its own limit.
	if err := report(f.caller, f.other, tools); err != nil {
		t.Errorf("a report about another agent: %v", err)
	}
	other := catalog.ReportCaller{Instance: f.instance(t), Agents: f.caller.Agents}
	if err := report(other, f.agent, tools); err != nil {
		t.Errorf("a report of another instance: %v", err)
	}
	f.clk.Advance(10 * time.Second)
	if err := report(f.caller, f.agent, tools); err != nil {
		t.Errorf("a report 10 seconds later: %v", err)
	}
}

// boundedReport brings, beyond its first, one new server with its tool,
// two new tools of the agent, a new definition of a known tool, a new model
// and a new digest of a known model.
func boundedReport(first bool) catalog.Report {
	r := catalog.Report{
		Servers: []catalog.ReportedServer{{Reference: `stdio:["files"]`, Transport: "stdio", Origin: "agent", Name: "files"}},
		Tools: []catalog.ReportedTool{
			{Kind: "mcp", Origin: "agent", Server: new(0), Name: "read_file", Definition: sha("read_file 1")},
			{Kind: "function", Origin: "agent", Name: "send_email", Definition: sha("send_email 1")},
		},
		Models: []catalog.ReportedModel{{Provider: "ollama", Endpoint: "http://gpu-01.internal:11434/", Name: "llama3.1:8b", Digest: "46e0"}},
	}
	if first {
		return r
	}
	r.Servers = append(r.Servers, catalog.ReportedServer{Reference: `stdio:["search"]`, Transport: "stdio", Origin: "agent", Name: "search"})
	r.Tools = append(r.Tools,
		catalog.ReportedTool{Kind: "mcp", Origin: "agent", Server: new(1), Name: "search"},
		catalog.ReportedTool{Kind: "function", Origin: "agent", Name: "post_message"},
		catalog.ReportedTool{Kind: "function", Origin: "agent", Name: "open_ticket"})
	r.Tools[1].Definition = sha("send_email 2")
	r.Models[0].Digest = "365c"
	r.Models = append(r.Models, catalog.ReportedModel{Provider: "openai", Endpoint: "https://api.openai.com/v1", Name: "gpt-4o"})
	return r
}

// Security test ST-75: a tooling report never approves, enables or unblocks anything, and beyond the agent's bound on what waits for review what it brings that is new is left out and stays unknown
func TestAReportBeyondTheBoundLeavesOutWhatIsNew(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.bound(t, `{"servers": 1, "tools": 3, "models": 1, "definitions": 2, "digests": 1}`)
	first := f.report(t, f.agent, boundedReport(true))
	if want := (catalog.Recorded{Servers: 1, Tools: 2, Models: 1, Definitions: 2, Digests: 1}); first.Recorded != want || first.LeftOut != (catalog.Recorded{}) {
		t.Fatalf("the first report: %+v", first)
	}

	// Every member of the second report would go beyond the bound: what is
	// new of each is left out, all of it, and the report is still recorded.
	second := f.report(t, f.agent, boundedReport(false))
	if want := (catalog.Recorded{Servers: 1, Tools: 3, Models: 1, Definitions: 1, Digests: 1}); second.Recorded != (catalog.Recorded{}) || second.LeftOut != want {
		t.Fatalf("the second report: %+v, want %+v left out", second, want)
	}
	servers, _, err := f.cat.ListServers(ctx, catalog.ServerFilter{}, "", 10)
	if err != nil || len(servers) != 1 || servers[0].Key != "files" {
		t.Errorf("servers %+v %v: the new server was not left out", servers, err)
	}
	tools, _, err := f.cat.ListTools(ctx, catalog.ToolFilter{}, nil, 10)
	if err != nil || len(tools) != 2 {
		t.Errorf("tools %+v %v: the new tools were not left out", tools, err)
	}
	if email := f.tool(t, "agent/send_email"); !slices.Equal(email.PendingDefinitions, []string{sha("send_email 1")}) {
		t.Errorf("the new definition was not left out: %v", email.PendingDefinitions)
	}
	models, _, err := f.cat.ListModels(ctx, catalog.ModelFilter{}, "", 10)
	if err != nil || len(models) != 1 || !slices.Equal(models[0].PendingDigests, []string{"46e0"}) {
		t.Errorf("models %+v %v: the new model or digest was not left out", models, err)
	}
	if n := len(f.events(t, "whitetower.catalog.discovered.v1")); n != 1 {
		t.Errorf("%d discovered events, want the first report's only", n)
	}
	if logs := f.logs.String(); !strings.Contains(logs, f.caller.Instance.String()) || strings.Contains(logs, "post_message") {
		t.Errorf("the log of what was left out: %s", logs)
	}

	// A report never approves, enables or unblocks anything.
	for _, s := range servers {
		if s.Status != "discovered" {
			t.Errorf("server %s is %s", s.Key, s.Status)
		}
	}
	for _, tool := range tools {
		if tool.Status != "discovered" || tool.Definition != "" {
			t.Errorf("tool %s is %s, pinning %q", tool.Key, tool.Status, tool.Definition)
		}
	}
	var enabled int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM whitetower.agent_tooling`).Scan(&enabled); err != nil || enabled != 0 {
		t.Errorf("%d entries enabled by reports: %v", enabled, err)
	}

	// Reviewers' decisions free room, and the same report then brings what
	// it brought.
	if _, err := f.cat.DeclinePendingFrom(ctx, f.adam, f.agent, "Not needed."); err != nil {
		t.Fatal(err)
	}
	if again := f.report(t, f.agent, boundedReport(false)); again.LeftOut != (catalog.Recorded{}) ||
		again.Recorded != (catalog.Recorded{Servers: 1, Tools: 3, Models: 1, Definitions: 1, Digests: 1}) {
		t.Errorf("the report once the room is free: %+v", again)
	}
}

// Two instances report the same agent at once: the agent's lock makes them
// count what waits for review one after the other, so that together they
// never go beyond the bound.
func TestConcurrentReportsOfOneAgentStayWithinTheBound(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.bound(t, `{"servers": 1, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}`)
	var wg sync.WaitGroup
	outcomes := make([]catalog.ReportOutcome, 2)
	errs := make([]error, 2)
	start := make(chan struct{})
	for i, ref := range []string{`stdio:["files"]`, `stdio:["search"]`} {
		caller := catalog.ReportCaller{Instance: f.instance(t), Agents: []uuid.UUID{f.agent}}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			outcomes[i], errs[i] = f.cat.RecordReport(ctx, caller, catalog.Report{
				Agent: f.agent, Servers: []catalog.ReportedServer{{Reference: ref, Transport: "stdio", Origin: "agent"}},
			})
		}()
	}
	close(start)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if got := outcomes[0].Recorded.Servers + outcomes[1].Recorded.Servers; got != 1 {
		t.Errorf("the two reports added %d servers, beyond the bound of 1: %+v", got, outcomes)
	}
	if got := outcomes[0].LeftOut.Servers + outcomes[1].LeftOut.Servers; got != 1 {
		t.Errorf("the two reports left out %d servers: %+v", got, outcomes)
	}
}

func TestAReportAsksForTheDefinitionsTheCoreLacks(t *testing.T) {
	f := setup(t)
	f.bound(t, `{"servers": 256, "tools": 4096, "models": 256, "definitions": 1, "digests": 4096}`)
	definition := []byte(`{"name":"send_email"}`)
	r := catalog.Report{Tools: []catalog.ReportedTool{
		{Kind: "function", Origin: "agent", Name: "send_email", Definition: sha(string(definition))},
		{Kind: "function", Origin: "agent", Name: "post_message", Definition: sha("post_message")},
	}}
	// The definition beyond the bound is left out, so the core asks for none
	// of it.
	if got := f.report(t, f.agent, r); len(got.MissingDefinitions) != 0 || got.LeftOut.Definitions != 2 {
		t.Fatalf("a report beyond the bound: %+v", got)
	}
	r.Tools = r.Tools[:1]
	if got := f.report(t, f.agent, r); !slices.Equal(got.MissingDefinitions, []string{sha(string(definition))}) {
		t.Fatalf("a report within the bound asks for %v", got.MissingDefinitions)
	}
	f.store(t, definition)
	if got := f.report(t, f.agent, r); len(got.MissingDefinitions) != 0 {
		t.Fatalf("a report asks for a definition stored already: %v", got.MissingDefinitions)
	}
}

// A report never calls for the governance version counter, nor waits for a
// lock that a halt or a block holds: an agent's row or its governance state,
// the fleet state, the counter, or the selector halts' lock. A report that is
// refused takes no lock at all.
func TestAReportWaitsForNoHaltLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	impatient := f.impatient(t)
	f.holding(t,
		"SELECT 1 FROM whitetower.agents FOR NO KEY UPDATE",
		"SELECT 1 FROM whitetower.governance_state FOR NO KEY UPDATE",
		"SELECT 1 FROM whitetower.fleet_state FOR UPDATE",
		"SELECT whitetower.next_governance_version()",
		"SELECT pg_advisory_xact_lock("+strconv.FormatInt(govstate.SelectorHaltsLock, 10)+")",
	)
	r := fullReport()
	r.Agent = f.agent
	if _, err := impatient.RecordReport(ctx, f.caller, r); err != nil {
		t.Fatalf("a report while a halt holds its locks: %v", err)
	}
}

func TestARefusedReportTakesNoLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	impatient := f.impatient(t)
	f.holding(t, "SELECT 1 FROM whitetower.settings WHERE key = 'catalog.redaction_rules' FOR UPDATE")
	malformed := fullReport()
	malformed.Agent = f.agent
	malformed.Servers[0].Reference = "https://api.githubcopilot.com/" + strings.Repeat("a", 2048)
	_, err := impatient.RecordReport(ctx, f.caller, malformed)
	refused(t, err, catalog.Invalid)
	outside := fullReport()
	outside.Agent = uuid.New()
	_, err = impatient.RecordReport(ctx, f.caller, outside)
	refused(t, err, catalog.Forbidden)
	// An allowed report reads the rules FOR SHARE, and waits for a change of
	// them.
	allowed := fullReport()
	allowed.Agent = f.agent
	var pgErr *pgconn.PgError
	if _, err := impatient.RecordReport(ctx, f.caller, allowed); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Errorf("an allowed report: got %v, want a lock timeout", err)
	}
}
