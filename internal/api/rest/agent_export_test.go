package rest

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// Security test ST-24: CSV exports neutralize cells that start with "=", "+",
// "-" or "@", a tab or a carriage return, after any spaces, and the parts of a
// cell that follow a ";" and start so.
func TestExportsNeutralizeWhatSpreadsheetsWouldRun(t *testing.T) {
	for cell, want := range map[string]string{
		"=1+1":                     "'=1+1",
		"+1":                       "'+1",
		"-1":                       "'-1",
		"@SUM(A1)":                 "'@SUM(A1)",
		"\tcmd":                    "'\tcmd",
		"\rcmd":                    "'\rcmd",
		"   =1+1":                  "'   =1+1",
		"production;=1+1":          "production;'=1+1",
		"team=finance; -x;@y;+z":   "team=finance;' -x;'@y;'+z",
		"a;;=b":                    "a;;'=b",
		"é;=HYPERLINK(\"x\")":      "é;'=HYPERLINK(\"x\")",
		"Sorts invoices.":          "Sorts invoices.",
		"1-2=3":                    "1-2=3",
		"'=already text":           "'=already text",
		"":                         "",
		";":                        ";",
		"   ":                      "   ",
		"2026-10-19T09:00:00.000Z": "2026-10-19T09:00:00.000Z",
	} {
		if got := neutralize(cell); got != want {
			t.Errorf("neutralize(%q) = %q, want %q", cell, got, want)
		}
	}
}

// neutralized checks what neutralize returned for a cell: no part of it,
// after any spaces, starts with what a spreadsheet runs, and it is the cell
// with quotes added, and nothing else.
func neutralized(cell, got string) error {
	for _, part := range strings.Split(got, ";") {
		if rest := strings.TrimLeft(part, " "); rest != "" && strings.ContainsRune(formulaStarts, rune(rest[0])) {
			return fmt.Errorf("the part %q starts a formula", part)
		}
	}
	i := 0
	for j := 0; j < len(got); j++ {
		switch {
		case i < len(cell) && got[j] == cell[i]:
			i++
		case got[j] != '\'':
			return fmt.Errorf("%q is not %q with quotes added", got, cell)
		}
	}
	if i != len(cell) {
		return fmt.Errorf("%q lost part of %q", got, cell)
	}
	return nil
}

// Whatever a cell holds, neutralize leaves no part of it that a spreadsheet
// would run, and only adds quotes.
func FuzzNeutralize(f *testing.F) {
	for _, seed := range []string{"=1+1", "a;=b", "  -x", "\t", "\r\n=x", ";;@", "'=x", "é;+x", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, cell string) {
		if err := neutralized(cell, neutralize(cell)); err != nil {
			t.Error(err)
		}
	})
}

// failingCoverage stands for plan P1-08, and fails from its second question
// on: an export reads the levels of each batch, so its second batch fails.
type failingCoverage struct {
	mu    sync.Mutex
	asked int
}

func (c *failingCoverage) Covered(context.Context, *db.Tx, []uuid.UUID, time.Time) ([]uuid.UUID, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.asked++; c.asked > 1 {
		return nil, errors.New("the halts could not be read")
	}
	return nil, nil
}

// lockedLogs holds what a server logs from the goroutines that serve its
// requests.
type lockedLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLogs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// insertAgents inserts agents agent-001 to agent-nnn straight into the
// database, Olivia's, justified by the use case given.
func insertAgents(t *testing.T, pool *db.DB, useCase uuid.UUID, n int) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `INSERT INTO whitetower.agents (id, slug, name, description, kind, framework,
		  deployment_location, environments, risk_tier, data_categories, use_case_id, labels, created_by)
		SELECT gen_random_uuid(), format('agent-%s', lpad(i::text, 3, '0')), 'Agent', 'An agent.', 'in_house',
		  'langgraph', 'eu-west-1', '{production}', 'low', '{financial_data}', $1, '{}', $2
		FROM generate_series(1, $3::integer) AS i`, useCase, uuid.MustParse(olivia), n); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by)
		SELECT gen_random_uuid(), id, $1, 'primary', $1 FROM whitetower.agents WHERE slug LIKE 'agent-%'`, uuid.MustParse(olivia)); err != nil {
		t.Fatal(err)
	}
}

// The export through the API: CSV with the columns of the operation, each
// cell neutralized, or a JSON array of the agents as getAgent shows them;
// without the names of people on request; with the filters and the
// visibility of listAgents; refused, before it starts, when malformed, beside
// another export of the caller's, or to a token without inventory.view.
func TestTheExportThroughTheAPI(t *testing.T) {
	opts, pool := inventoryStore(t, map[string]string{olivia: "Olivia Owner", otto: "Otto Owner"})
	send := sender(Handler(opts))
	as := func(p auth.Principal) func(method, path, as, body string, header http.Header) result {
		o := opts
		o.Authenticator = fixedAuthenticator{p: p}
		return sender(Handler(o))
	}
	res := send(http.MethodPost, "/use-cases", olivia, useCaseJSON, nil)
	var uc gen.UseCase
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &uc) != nil {
		t.Fatalf("createUseCase: %d %s", res.status, res.body)
	}
	crafted := strings.NewReplacer(`"name":"Invoice triage"`, `"name":"-Invoice triage"`,
		`"description":"Sorts invoices."`, `"description":"=HYPERLINK(\"https://evil.example\");@SUM(A1)"`,
		`"kind"`, `"labels":{"team":"finance","cost":"=1+1"},"kind"`).Replace(proposalJSON(uc.Id))
	res = send(http.MethodPost, "/agents", olivia, crafted, nil)
	var agent gen.Agent
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &agent) != nil {
		t.Fatalf("proposeAgent: %d %s", res.status, res.body)
	}
	if res := send(http.MethodPost, "/agents/"+agent.Id.String()+"/delegates", olivia, fmt.Sprintf(`{"principalId":%q}`, otto), nil); res.status != http.StatusCreated {
		t.Fatalf("addAgentDelegate: %d %s", res.status, res.body)
	}

	res = send(http.MethodGet, "/agents/export", olivia, "", nil)
	if res.status != http.StatusOK || res.header.Get("Content-Type") != "text/csv; charset=utf-8" ||
		res.header.Get("Content-Disposition") != `attachment; filename="agents.csv"` {
		t.Fatalf("exportAgents: %d %v %s", res.status, res.header, res.body)
	}
	if !bytes.HasSuffix(res.body, []byte("\r\n")) {
		t.Errorf("the CSV's lines do not end with CRLF: %q", res.body)
	}
	rows, err := csv.NewReader(bytes.NewReader(res.body)).ReadAll()
	if err != nil || len(rows) != 2 || !slices.Equal(rows[0], exportColumns) {
		t.Fatalf("the CSV: %v, %v", rows, err)
	}
	cell := map[string]string{}
	for i, column := range rows[0] {
		cell[column] = rows[1][i]
	}
	for column, want := range map[string]string{
		"id": agent.Id.String(), "slug": "invoice-triage", "name": "'-Invoice triage",
		"description":  `'=HYPERLINK("https://evil.example");'@SUM(A1)`,
		"labels":       "cost==1+1;team=finance",
		"environments": "production", "dataCategories": "financial_data", "riskTier": "high",
		"lifecycleState": "draft", "runState": "running", "coverage": "C0", "primaryOwnerId": olivia,
		"primaryOwnerName": "Olivia Owner", "delegateIds": otto, "drillEligible": "false",
		"createdAt": "2026-10-19T09:00:00.000Z", "activatedAt": "", "retiredAt": "", "vendor": "", "framework": "langgraph",
	} {
		if cell[column] != want {
			t.Errorf("column %s: %q, want %q", column, cell[column], want)
		}
	}

	res = send(http.MethodGet, "/agents/export?pseudonymize=true", olivia, "", nil)
	if res.status != http.StatusOK || bytes.Contains(res.body, []byte("Olivia")) || bytes.Contains(res.body, []byte("Otto")) {
		t.Errorf("a pseudonymized CSV export: %d %s", res.status, res.body)
	}

	res = send(http.MethodGet, "/agents/export?format=json", olivia, "", nil)
	var agents []gen.Agent
	if res.status != http.StatusOK || res.header.Get("Content-Type") != "application/json" ||
		res.header.Get("Content-Disposition") != `attachment; filename="agents.json"` ||
		json.Unmarshal(res.body, &agents) != nil || len(agents) != 1 || agents[0].Id != agent.Id ||
		*agents[0].PrimaryOwner.DisplayName != "Olivia Owner" || agents[0].Description != `=HYPERLINK("https://evil.example");@SUM(A1)` {
		t.Fatalf("a JSON export: %d %v %s", res.status, res.header, res.body)
	}
	res = send(http.MethodGet, "/agents/export?format=json&pseudonymize=true", olivia, "", nil)
	if res.status != http.StatusOK || json.Unmarshal(res.body, &agents) != nil || len(agents) != 1 ||
		bytes.Contains(res.body, []byte("displayName")) || agents[0].Delegates[0].Id.String() != otto {
		t.Errorf("a pseudonymized JSON export: %d %s", res.status, res.body)
	}

	for query, want := range map[string]int{"state=active": 0, "state=draft": 1, "q=triage": 1, "coverage=C1": 0} {
		res := send(http.MethodGet, "/agents/export?"+query, olivia, "", nil)
		if rows, err := csv.NewReader(bytes.NewReader(res.body)).ReadAll(); res.status != http.StatusOK || err != nil || len(rows) != want+1 {
			t.Errorf("%q: %d %s, want %d agents", query, res.status, res.body, want)
		}
	}
	res = as(auth.Principal{ID: uuid.NewString(), Kind: auth.Human, Name: "Uma User", Roles: []string{"user"}})(
		http.MethodGet, "/agents/export?format=json", "", "", nil)
	if res.status != http.StatusOK || strings.TrimSpace(string(res.body)) != "[]" {
		t.Errorf("whoever sees only active agents: %d %s", res.status, res.body)
	}

	for _, query := range []string{"format=xml", "state=paused", "label=team", "q=%00"} {
		problemOf(t, send(http.MethodGet, "/agents/export?"+query, olivia, "", nil), problem.BadRequest)
	}
	scoped := auth.Principal{ID: olivia, Kind: auth.Human, Name: "Olivia Owner", Roles: []string{"owner"}, Scopes: []string{"identity.me.read"}}
	problemOf(t, as(scoped)(http.MethodGet, "/agents/export", "", "", nil), problem.Forbidden)

	open, err := opts.Inventory.Export(context.Background(), auth.Principal{ID: olivia, Kind: auth.Human, Roles: []string{"owner"}},
		inventory.AgentFilter{}, "csv", false)
	if err != nil {
		t.Fatal(err)
	}
	res = send(http.MethodGet, "/agents/export", olivia, "", nil)
	if problemOf(t, res, problem.RateLimited); res.header.Get("Retry-After") != "1" {
		t.Errorf("an export beside another: Retry-After %q", res.header.Get("Retry-After"))
	}
	open.Close()
	if res := send(http.MethodGet, "/agents/export", olivia, "", nil); res.status != http.StatusOK {
		t.Errorf("once the other export ended: %d %s", res.status, res.body)
	}

	// Every export that started was recorded, and no refused one: two in
	// each format, four filtered, the user's, the one opened beside, and the
	// last.
	if n := exportsRecorded(t, pool); n != 11 {
		t.Errorf("%d exports recorded, want 11", n)
	}
}

// An export that fails once it has started is cut off: the client gets an
// error as it reads the body, not a body that looks whole, and the server
// logs why. One that fails on its first batch is a problem, before anything
// is sent.
func TestAnExportThatFailsMidwayIsCutOff(t *testing.T) {
	covered := &failingCoverage{}
	opts, pool := inventoryStoreWith(t, map[string]string{olivia: "Olivia Owner"}, covered)
	logs := &lockedLogs{}
	opts.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	res := sender(Handler(opts))(http.MethodPost, "/use-cases", olivia, useCaseJSON, nil)
	var uc gen.UseCase
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &uc) != nil {
		t.Fatalf("createUseCase: %d %s", res.status, res.body)
	}
	insertAgents(t, pool, uc.Id, 250)
	srv := httptest.NewServer(Handler(opts))
	t.Cleanup(srv.Close)
	for _, format := range []string{"csv", "json"} {
		t.Run(format, func(t *testing.T) {
			covered.mu.Lock()
			covered.asked = 0
			covered.mu.Unlock()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+BasePath+"/agents/export?format="+format, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Test-Principal", olivia)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || err == nil {
				t.Fatalf("got %d and %v after %d bytes, want 200 and an error as the body is read", resp.StatusCode, err, len(body))
			}
			if !bytes.Contains(body, []byte("agent-200")) || bytes.Contains(body, []byte("agent-201")) {
				t.Errorf("the body before the cut does not hold the first batch alone: %d bytes", len(body))
			}
		})
	}
	if !strings.Contains(logs.String(), "an export failed midway, and was cut off") {
		t.Errorf("the server's log: %s", logs.String())
	}

	covered.mu.Lock()
	covered.asked = 1
	covered.mu.Unlock()
	problemOf(t, sender(Handler(opts))(http.MethodGet, "/agents/export", olivia, "", nil), problem.Internal)

	// Each export was recorded before it read any agent, those cut off
	// included.
	if n := exportsRecorded(t, pool); n != 3 {
		t.Errorf("%d exports recorded, want 3", n)
	}
}

// exportsRecorded counts the exports that the audit log records.
func exportsRecorded(t *testing.T, pool *db.DB) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM whitetower.audit_events WHERE type = 'whitetower.inventory.exported.v1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
