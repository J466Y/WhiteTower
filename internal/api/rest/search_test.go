package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// lockWaits counts the sessions of the database that wait for a lock.
func lockWaits(t *testing.T, pool *db.DB) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// slugsOf decodes a page of agents, and returns their slugs.
func slugsOf(t *testing.T, res result) []string {
	t.Helper()
	var list gen.AgentList
	if res.status != http.StatusOK || json.Unmarshal(res.body, &list) != nil {
		t.Fatalf("listAgents: %d %s", res.status, res.body)
	}
	slugs := []string{}
	for _, a := range list.Agents {
		slugs = append(slugs, a.Slug)
	}
	return slugs
}

// The filters and the search of listAgents and listUseCases through the API:
// each parameter reaches the inventory, a malformed one is a bad request, a
// search beside another of the caller's is rate-limited, and one that runs
// out of time is unavailable for a moment, logged without what it looked for.
func TestFiltersAndTheSearchThroughTheAPI(t *testing.T) {
	opts, pool := inventoryStore(t, map[string]string{olivia: "Olivia Owner", otto: "Otto Owner"})
	var logs bytes.Buffer
	opts.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	send := sender(Handler(opts))
	res := send(http.MethodPost, "/use-cases", olivia, useCaseJSON, nil)
	var uc gen.UseCase
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &uc) != nil {
		t.Fatalf("createUseCase: %d %s", res.status, res.body)
	}
	for _, body := range []string{
		strings.Replace(proposalJSON(uc.Id), `"kind"`, `"labels":{"team":"finance"},"kind"`, 1),
		fmt.Sprintf(`{"slug":"lead-scoring","name":"Lead scoring","description":"Ranks leads.","kind":"in_house",
			"framework":"langgraph","deploymentLocation":"eu-west-1","environments":["staging"],"riskTier":"low",
			"dataCategories":["financial_data"],"useCaseId":%q,"labels":{"team":"sales"}}`, uc.Id),
	} {
		if res := send(http.MethodPost, "/agents", otto, body, nil); res.status != http.StatusCreated {
			t.Fatalf("proposeAgent: %d %s", res.status, res.body)
		}
	}
	for query, want := range map[string][]string{
		"":                                  {"invoice-triage", "lead-scoring"},
		"state=draft&state=active":          {"invoice-triage", "lead-scoring"},
		"state=active":                      {},
		"riskTier=low&riskTier=medium":      {"lead-scoring"},
		"environment=production":            {"invoice-triage"},
		"label=team%3Dsales":                {"lead-scoring"},
		"ownerId=" + otto:                   {"invoice-triage", "lead-scoring"},
		"ownerId=" + olivia:                 {},
		"useCaseId=" + uc.Id.String():       {"invoice-triage", "lead-scoring"},
		"q=" + url.QueryEscape("LEADS"):     {"lead-scoring"},
		"q=triage&label=team%3Dfinance":     {"invoice-triage"},
		"q=triage&environment=staging":      {},
		"q=" + url.QueryEscape("  ranks  "): {"lead-scoring"},
		"coverage=C0":                       {"invoice-triage", "lead-scoring"},
		"coverage=C1&coverage=C3":           {},
		"coverage=C0&limit=1":               {"invoice-triage"},
	} {
		if got := slugsOf(t, send(http.MethodGet, "/agents?"+query, olivia, "", nil)); !slices.Equal(got, want) {
			t.Errorf("%q: got %v, want %v", query, got, want)
		}
	}
	for _, query := range []string{
		"state=paused", "riskTier=extreme", "environment=Production", "label=team", "label=Team%3Dsales",
		"q=" + strings.Repeat("q", 201), "q=%00", "q=%FF", "ownerId=olivia", "coverage=C4", "coverage=C0&coverage=C0",
	} {
		problemOf(t, send(http.MethodGet, "/agents?"+query, olivia, "", nil), problem.BadRequest)
	}
	for query, want := range map[string]int{
		"status=draft": 1, "status=validated&status=rejected": 0, "q=TRIAGE": 1, "q=sorts": 1, "q=nothing": 0,
	} {
		var list gen.UseCaseList
		if res := send(http.MethodGet, "/use-cases?"+query, olivia, "", nil); res.status != http.StatusOK ||
			json.Unmarshal(res.body, &list) != nil || len(list.UseCases) != want {
			t.Errorf("listUseCases %q: %d %s, want %d use cases", query, res.status, res.body, want)
		}
	}
	for _, query := range []string{"status=paused", "status=draft&status=draft", "q=%00"} {
		problemOf(t, send(http.MethodGet, "/use-cases?"+query, olivia, "", nil), problem.BadRequest)
	}

	// A lock of the whole table keeps every read of it waiting, past the
	// statement timeout. While a search of Olivia's waits, her next one is
	// refused at once.
	held, release, holder := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		holder <- pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
			if _, err := tx.Exec(ctx, `LOCK TABLE whitetower.agents IN ACCESS EXCLUSIVE MODE`); err != nil {
				return err
			}
			close(held)
			<-release
			return nil
		})
	}()
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	<-held
	waiting := make(chan result, 1)
	go func() {
		waiting <- send(http.MethodGet, "/agents?q=confidential-project&label=team%3Dhidden-team", olivia, "", nil)
	}()
	for deadline := time.Now().Add(10 * time.Second); lockWaits(t, pool) < 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the search never waited for the lock")
		}
	}
	res = send(http.MethodGet, "/agents?q=lead", olivia, "", nil)
	if problemOf(t, res, problem.RateLimited); res.header.Get("Retry-After") != "1" {
		t.Errorf("a search beside another: Retry-After %q", res.header.Get("Retry-After"))
	}
	res = <-waiting
	free()
	if err := <-holder; err != nil {
		t.Fatal(err)
	}
	if problemOf(t, res, problem.Unavailable); res.header.Get("Retry-After") != "5" {
		t.Errorf("a search out of time: Retry-After %q", res.header.Get("Retry-After"))
	}
	logged := logs.String()
	if !strings.Contains(logged, `"level":"WARN"`) || !strings.Contains(logged, `"operation":"listAgents"`) ||
		strings.Contains(logged, "confidential-project") || strings.Contains(logged, "hidden-team") {
		t.Errorf("the log of a search out of time: %s", logged)
	}
}
