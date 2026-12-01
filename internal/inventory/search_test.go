package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// filtered returns the slugs of every agent that the filter selects for the
// caller, a page of size at a time.
func (f *fixture) filtered(t *testing.T, caller auth.Principal, filter inventory.AgentFilter, size int) []string {
	t.Helper()
	var slugs []string
	after := ""
	for {
		page, next, err := f.inv.List(context.Background(), caller, filter, after, size)
		if err != nil {
			t.Fatalf("%+v: %v", filter, err)
		}
		for _, a := range page {
			slugs = append(slugs, a.Slug)
		}
		if next == "" {
			return slugs
		}
		after = next
	}
}

// threeAgents proposes three agents that differ in every member a filter
// reads, and returns the use case that justifies alpha and charlie:
//   - alpha, Olivia's draft, high risk, in production, labels team=finance
//     and tier=gold, justified by the first use case;
//   - bravo, Olivia's draft with Otto as a delegate, low risk, in staging,
//     label team=sales, justified by the second use case;
//   - charlie, Otto's active agent, medium risk, in production and staging,
//     label team=finance, justified by the first use case.
func (f *fixture) threeAgents(t *testing.T) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	first, second := f.useCase(t, f.olivia).ID, f.useCase(t, f.olivia).ID

	alpha := proposal("alpha", first)
	alpha.Labels = map[string]string{"team": "finance", "tier": "gold"}
	bravo := proposal("bravo", second)
	bravo.Name, bravo.Description = "Lead scoring", "Ranks 100% of new leads_by score."
	bravo.RiskTier, bravo.Environments, bravo.Labels = "low", []string{"staging"}, map[string]string{"team": "sales"}
	charlie := proposal("charlie", first)
	charlie.Name, charlie.Description = "Contract review", `Reads the contracts under C:\legal.`
	charlie.RiskTier, charlie.Environments = "medium", []string{"production", "staging"}

	for _, p := range []struct {
		by auth.Principal
		in inventory.NewAgent
	}{{f.olivia, alpha}, {f.olivia, bravo}, {f.otto, charlie}} {
		a, err := f.inv.Propose(ctx, p.by, p.in)
		if err != nil {
			t.Fatal(err)
		}
		switch a.Slug {
		case "bravo":
			if _, err := f.inv.AddDelegate(ctx, f.olivia, a.ID, uuid.MustParse(f.otto.ID)); err != nil {
				t.Fatal(err)
			}
		case "charlie":
			f.set(t, `UPDATE whitetower.agents SET lifecycle_state = 'active', harness = '{"description": "a container"}'
				WHERE id = $1`, a.ID)
		}
	}
	return first
}

// The teams of the agents that bulk inserts, by the rest of their number
// divided by five.
var teams = []string{"finance", "sales", "support", "legal", "ops"}

// bulkSize is how many agents bulk inserts: a few thousand (step 9).
const bulkSize = 2400

// bulk inserts bulkSize agents straight into the database, as an import
// would, all Olivia's: agent i is bulk-iiii, named "Bulk agent i" and
// described as "Agent number iiii", with the risk tier of the rest of i
// divided by four, in production when i is even and in staging otherwise, of
// the team of teams, and active when i is a multiple of three, a draft
// otherwise.
func (f *fixture) bulk(t *testing.T) {
	t.Helper()
	olivia := uuid.MustParse(f.olivia.ID)
	f.set(t, `INSERT INTO whitetower.agents (id, slug, name, description, kind, framework, deployment_location,
		  environments, risk_tier, data_categories, use_case_id, lifecycle_state, harness, labels, created_by,
		  created_at, updated_at, activated_at)
		SELECT gen_random_uuid(), format('bulk-%s', lpad(i::text, 4, '0')), format('Bulk agent %s', i),
		  format('Agent number %s', lpad(i::text, 4, '0')), 'in_house', 'langgraph', 'eu-west-1',
		  CASE WHEN i % 2 = 0 THEN '{production}'::text[] ELSE '{staging}'::text[] END,
		  (ARRAY['low', 'medium', 'high', 'critical'])[i % 4 + 1], '{financial_data}', $1,
		  CASE WHEN i % 3 = 0 THEN 'active' ELSE 'draft' END,
		  CASE WHEN i % 3 = 0 THEN '{"description": "a container"}'::jsonb END,
		  jsonb_build_object('team', ($2::text[])[i % 5 + 1]), $3, $4, $4,
		  CASE WHEN i % 3 = 0 THEN $4::timestamptz END
		FROM generate_series(1, $5::integer) AS i`, f.useCase(t, f.olivia).ID, teams, olivia, epoch, bulkSize)
	f.set(t, `INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by, assigned_at)
		SELECT gen_random_uuid(), id, $1, 'primary', $1, $2 FROM whitetower.agents WHERE slug LIKE 'bulk-%'`, olivia, epoch)
}

// bulkSlugs returns, in order, the slugs of the agents that bulk inserts for
// whose number keep holds.
func bulkSlugs(keep func(i int) bool) []string {
	var slugs []string
	for i := 1; i <= bulkSize; i++ {
		if keep(i) {
			slugs = append(slugs, fmt.Sprintf("bulk-%04d", i))
		}
	}
	return slugs
}

// Filters and the search page through a few thousand agents (step 9): the
// pages hold every agent selected, once and in order, for whoever sees them
// all and for whoever sees only the active ones.
func TestFiltersPageThroughAFewThousandAgents(t *testing.T) {
	f := setup(t)
	f.bulk(t)
	for _, c := range []struct {
		name   string
		caller auth.Principal
		filter inventory.AgentFilter
		want   []string
	}{
		{"every agent", f.omar, inventory.AgentFilter{}, bulkSlugs(func(int) bool { return true })},
		{"the active ones", f.uma, inventory.AgentFilter{}, bulkSlugs(func(i int) bool { return i%3 == 0 })},
		{
			"high risk in production", f.omar,
			inventory.AgentFilter{RiskTiers: []string{"high"}, Environment: "production"},
			bulkSlugs(func(i int) bool { return i%4 == 2 }),
		},
		{
			"active drafts of a team", f.uma,
			inventory.AgentFilter{States: []string{"draft", "active"}, Labels: []string{"team=legal"}},
			bulkSlugs(func(i int) bool { return i%3 == 0 && i%5 == 3 }),
		},
		{"a number", f.omar, inventory.AgentFilter{Text: "number 12"}, bulkSlugs(func(i int) bool { return i/100 == 12 })},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := f.filtered(t, c.caller, c.filter, 200); !slices.Equal(got, c.want) {
				t.Errorf("got %d agents, want %d: %v", len(got), len(c.want), got)
			}
		})
	}
}

// Each filter selects the agents that match it, and several select those
// that match all of them (INV-09). A principal or a use case that does not
// exist selects nothing, and is no refusal.
func TestEachFilterSelectsTheAgentsThatMatchIt(t *testing.T) {
	f := setup(t)
	first := f.threeAgents(t)
	otto, olivia, nobody := uuid.MustParse(f.otto.ID), uuid.MustParse(f.olivia.ID), uuid.Must(uuid.NewV7())
	for _, c := range []struct {
		name   string
		filter inventory.AgentFilter
		want   []string
	}{
		{"none", inventory.AgentFilter{}, []string{"alpha", "bravo", "charlie"}},
		{"empty lists", inventory.AgentFilter{States: []string{}, RiskTiers: []string{}, Coverage: []string{}, Labels: []string{}}, []string{"alpha", "bravo", "charlie"}},
		{"a state", inventory.AgentFilter{States: []string{"active"}}, []string{"charlie"}},
		{"states", inventory.AgentFilter{States: []string{"draft", "retired"}}, []string{"alpha", "bravo"}},
		{"a primary owner or a delegate", inventory.AgentFilter{OwnerID: &otto}, []string{"bravo", "charlie"}},
		{"an owner", inventory.AgentFilter{OwnerID: &olivia}, []string{"alpha", "bravo"}},
		{"nobody", inventory.AgentFilter{OwnerID: &nobody}, nil},
		{"risk tiers", inventory.AgentFilter{RiskTiers: []string{"low", "medium"}}, []string{"bravo", "charlie"}},
		{"an environment", inventory.AgentFilter{Environment: "staging"}, []string{"bravo", "charlie"}},
		{"an environment of none", inventory.AgentFilter{Environment: "test"}, nil},
		{"a label", inventory.AgentFilter{Labels: []string{"team=finance"}}, []string{"alpha", "charlie"}},
		{"labels", inventory.AgentFilter{Labels: []string{"team=finance", "tier=gold"}}, []string{"alpha"}},
		{"a label's value in another case", inventory.AgentFilter{Labels: []string{"team=Finance"}}, nil},
		{"a use case", inventory.AgentFilter{UseCaseID: &first}, []string{"alpha", "charlie"}},
		{"a use case that does not exist", inventory.AgentFilter{UseCaseID: &nobody}, nil},
		{"several", inventory.AgentFilter{States: []string{"draft"}, Labels: []string{"team=finance"}, Environment: "production"}, []string{"alpha"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := f.filtered(t, f.omar, c.filter, 2); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// The search finds its text, whatever its case, in the slug, the name or the
// description. What ILIKE reads as a wildcard or an escape is text, spaces
// around the text do not count, and a blank text looks for nothing.
func TestTheSearchFindsItsTextInTheSlugTheNameOrTheDescription(t *testing.T) {
	f := setup(t)
	f.threeAgents(t)
	for _, c := range []struct {
		text string
		want []string
	}{
		{"ALPHA", []string{"alpha"}},
		{"lead SCOR", []string{"bravo"}},
		{"suppliers", []string{"alpha"}},
		{"100%", []string{"bravo"}},
		{"%", []string{"bravo"}},
		{"_", []string{"bravo"}},
		{`C:\legal`, []string{"charlie"}},
		{`\`, []string{"charlie"}},
		{"  contract review  ", []string{"charlie"}},
		{"   ", []string{"alpha", "bravo", "charlie"}},
		{"nothing of the kind", nil},
	} {
		t.Run(c.text, func(t *testing.T) {
			if got := f.filtered(t, f.omar, inventory.AgentFilter{Text: c.text}, 2); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// A malformed filter is refused from what it holds alone, as the API's
// schema says, and so are texts that PostgreSQL could not take: invalid
// UTF-8 and NUL characters.
func TestMalformedFiltersAreRefused(t *testing.T) {
	f := setup(t)
	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = "key" + strings.Repeat("x", i) + "=v"
	}
	for _, c := range []struct {
		name   string
		filter inventory.AgentFilter
	}{
		{"nine states", inventory.AgentFilter{States: []string{"draft", "proposed", "validated", "ready", "active", "suspended", "retired", "rejected", "draft"}}},
		{"an unknown state", inventory.AgentFilter{States: []string{"paused"}}},
		{"a state twice", inventory.AgentFilter{States: []string{"draft", "draft"}}},
		{"an unknown risk tier", inventory.AgentFilter{RiskTiers: []string{"extreme"}}},
		{"five risk tiers", inventory.AgentFilter{RiskTiers: []string{"low", "medium", "high", "critical", "low"}}},
		{"an unknown coverage level", inventory.AgentFilter{Coverage: []string{"C4"}}},
		{"an environment that is not a slug", inventory.AgentFilter{Environment: "Prod!"}},
		{"a label without a value", inventory.AgentFilter{Labels: []string{"team"}}},
		{"a label with a malformed key", inventory.AgentFilter{Labels: []string{"Team=finance"}}},
		{"a label with a long value", inventory.AgentFilter{Labels: []string{"team=" + strings.Repeat("v", 256)}}},
		{"a label with a NUL", inventory.AgentFilter{Labels: []string{"team=fin\x00ance"}}},
		{"a label that is not UTF-8", inventory.AgentFilter{Labels: []string{"team=\xff"}}},
		{"a label's key twice", inventory.AgentFilter{Labels: []string{"team=finance", "team=sales"}}},
		{"seventeen labels", inventory.AgentFilter{Labels: seventeen}},
		{"a long text", inventory.AgentFilter{Text: strings.Repeat("t", 201)}},
		{"a text with a NUL", inventory.AgentFilter{Text: "invoice\x00"}},
		{"a text that is not UTF-8", inventory.AgentFilter{Text: "\xffinvoice"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := f.inv.List(context.Background(), f.omar, c.filter, "", 50)
			refused(t, err, inventory.Invalid)
		})
	}
}

// Whoever sees only active agents filters and searches only those: no
// filter, and no search, selects an agent that they may not see.
func TestWhoeverSeesOnlyActiveAgentsFiltersOnlyThose(t *testing.T) {
	f := setup(t)
	first := f.threeAgents(t)
	olivia := uuid.MustParse(f.olivia.ID)
	for _, c := range []struct {
		name   string
		filter inventory.AgentFilter
		want   []string
	}{
		{"none", inventory.AgentFilter{}, []string{"charlie"}},
		{"the state of a draft", inventory.AgentFilter{States: []string{"draft"}}, nil},
		{"the owner of drafts", inventory.AgentFilter{OwnerID: &olivia}, nil},
		{"the label of a draft", inventory.AgentFilter{Labels: []string{"tier=gold"}}, nil},
		{"the name of a draft", inventory.AgentFilter{Text: "invoice"}, nil},
		{"a use case of a draft and an active agent", inventory.AgentFilter{UseCaseID: &first}, []string{"charlie"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := f.filtered(t, f.uma, c.filter, 2); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// A search never reads the agents that the caller may not see: the CASE of
// the query rejects them before the search reads their texts, so that what
// a search costs tells nothing of them. Four hundred drafts carry crafted
// descriptions, on which the search's pattern costs PostgreSQL the length
// of the text times the length of the pattern. They are longer than the
// API allows, so that a few rows make the cost plain: read, they hold the
// search past the statement timeout, as an operator's search shows.
func TestASearchNeverReadsWhatTheCallerMayNotSee(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.threeAgents(t)
	f.set(t, `INSERT INTO whitetower.agents (id, slug, name, description, kind, framework, deployment_location,
		  environments, risk_tier, data_categories, use_case_id, labels, created_by)
		SELECT gen_random_uuid(), 'crafted-' || i, 'Crafted', repeat('a', 50000), 'in_house', 'langgraph', 'eu-west-1',
		  '{production}', 'low', '{financial_data}', $1, '{}', $2
		FROM generate_series(1, 400) AS i`, f.useCase(t, f.olivia).ID, uuid.MustParse(f.olivia.ID))
	crafted := inventory.AgentFilter{Text: strings.Repeat("a", 199) + "b"}
	page, _, err := f.inv.List(ctx, f.uma, crafted, "", 50)
	if err != nil || len(page) != 0 {
		t.Fatalf("whoever sees only active agents: %v, %v; want no agent at once", page, err)
	}
	_, _, err = f.inv.List(ctx, f.omar, crafted, "", 50)
	refused(t, err, inventory.TimedOut)
}

// A search runs through the gate of searches, once its filter passed its
// checks: a caller runs one search at a time, and a replica four, beyond
// which a search is refused at once, for the caller to retry. A list
// without a search does not go through the gate.
func TestSearchesGoThroughTheGateOfSearches(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.threeAgents(t)
	search := inventory.AgentFilter{Text: "alpha"}
	leave, err := inventory.OccupySearches(f.inv, f.olivia.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.inv.List(ctx, f.olivia, search, "", 50)
	refused(t, err, inventory.Busy)
	_, _, err = f.inv.List(ctx, f.olivia, inventory.AgentFilter{Text: "\xff"}, "", 50)
	refused(t, err, inventory.Invalid)
	if _, _, err := f.inv.List(ctx, f.olivia, inventory.AgentFilter{States: []string{"draft"}}, "", 50); err != nil {
		t.Errorf("a list without a search: %v", err)
	}
	if _, _, err := f.inv.List(ctx, f.otto, search, "", 50); err != nil {
		t.Errorf("another caller's search: %v", err)
	}
	for _, p := range []auth.Principal{f.otto, f.alex, f.omar} {
		if _, err := inventory.OccupySearches(f.inv, p.ID); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err = f.inv.List(ctx, f.uma, search, "", 50)
	refused(t, err, inventory.Busy)
	leave()
	if _, _, err := f.inv.List(ctx, f.uma, search, "", 50); err != nil {
		t.Errorf("once a search ended: %v", err)
	}
}

// A filtered read that runs longer than the inventory lets a statement run
// is refused as having run out of time. One whose request ends, as when its
// client goes away, is no timeout.
func TestAFilteredReadThatRunsOutOfTimeIsRefused(t *testing.T) {
	f := setup(t)
	f.threeAgents(t)
	// A lock of the whole table keeps every read of it waiting.
	held, release, holder := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		holder <- f.pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
			if _, err := tx.Exec(ctx, `LOCK TABLE whitetower.agents IN ACCESS EXCLUSIVE MODE`); err != nil {
				return err
			}
			close(held)
			<-release
			return nil
		})
	}()
	t.Cleanup(func() {
		close(release)
		if err := <-holder; err != nil {
			t.Error(err)
		}
	})
	<-held

	start := time.Now()
	_, _, err := f.inv.List(context.Background(), f.omar, inventory.AgentFilter{Text: "alpha"}, "", 50)
	refused(t, err, inventory.TimedOut)
	if took := time.Since(start); took < time.Second || took > 10*time.Second {
		t.Errorf("the read ran for %s, want about the statement timeout of 1s", took)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := f.inv.List(ctx, f.omar, inventory.AgentFilter{Text: "alpha"}, "", 50)
		done <- err
	}()
	f.awaitLockWaits(t, 1)
	cancel()
	err = <-done
	if r := (*inventory.Refusal)(nil); err == nil || errors.As(err, &r) {
		t.Errorf("a read whose request ended: %v, want an error that is no refusal", err)
	}
}

// Use cases are filtered by status and searched in their title and
// description, as agents are; whoever sees only active agents filters and
// searches only the use cases of active agents; a malformed filter is
// refused; and a search goes through the gate of searches.
func TestUseCasesAreFilteredAndSearched(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	create := func(title, description, status string) uuid.UUID {
		t.Helper()
		uc, err := f.inv.CreateUseCase(ctx, f.olivia, inventory.NewUseCase{
			Title: title, Description: description, BusinessJustification: "Saves time.", DataCategories: []string{"financial_data"},
		})
		if err != nil {
			t.Fatal(err)
		}
		f.set(t, `UPDATE whitetower.use_cases SET status = $2 WHERE id = $1`, uc.ID, status)
		return uc.ID
	}
	invoices := create("Invoice triage", "Sorts the invoices that suppliers send.", "draft")
	leads := create("Lead scoring", "Ranks 100% of new leads.", "submitted")
	contracts := create("Contract review", "Reads contracts.", "validated")
	a, err := f.inv.Propose(ctx, f.olivia, proposal("contract-reader", contracts))
	if err != nil {
		t.Fatal(err)
	}
	f.set(t, `UPDATE whitetower.agents SET lifecycle_state = 'active', harness = '{"description": "a container"}' WHERE id = $1`, a.ID)

	listed := func(caller auth.Principal, filter inventory.UseCaseFilter) []uuid.UUID {
		t.Helper()
		var ids []uuid.UUID
		var before *uuid.UUID
		for {
			page, more, err := f.inv.ListUseCases(ctx, caller, filter, before, 2)
			if err != nil {
				t.Fatalf("%+v: %v", filter, err)
			}
			for _, uc := range page {
				ids = append(ids, uc.ID)
			}
			if !more {
				return ids
			}
			before = &page[len(page)-1].ID
		}
	}
	for _, c := range []struct {
		name   string
		caller auth.Principal
		filter inventory.UseCaseFilter
		want   []uuid.UUID
	}{
		{"none", f.alex, inventory.UseCaseFilter{}, []uuid.UUID{contracts, leads, invoices}},
		{"no status", f.alex, inventory.UseCaseFilter{Statuses: []string{}}, []uuid.UUID{contracts, leads, invoices}},
		{"a status", f.alex, inventory.UseCaseFilter{Statuses: []string{"submitted"}}, []uuid.UUID{leads}},
		{"statuses", f.alex, inventory.UseCaseFilter{Statuses: []string{"draft", "validated"}}, []uuid.UUID{contracts, invoices}},
		{"a title", f.alex, inventory.UseCaseFilter{Text: "LEAD"}, []uuid.UUID{leads}},
		{"a description", f.alex, inventory.UseCaseFilter{Text: "suppliers"}, []uuid.UUID{invoices}},
		{"a wildcard as text", f.alex, inventory.UseCaseFilter{Text: "%"}, []uuid.UUID{leads}},
		{"a status and a text", f.alex, inventory.UseCaseFilter{Statuses: []string{"draft"}, Text: "lead"}, nil},
		{"the use cases of active agents", f.uma, inventory.UseCaseFilter{}, []uuid.UUID{contracts}},
		{"the status of another", f.uma, inventory.UseCaseFilter{Statuses: []string{"submitted"}}, nil},
		{"the title of another", f.uma, inventory.UseCaseFilter{Text: "lead"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := listed(c.caller, c.filter); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
	for _, filter := range []inventory.UseCaseFilter{
		{Statuses: []string{"paused"}},
		{Statuses: []string{"draft", "draft"}},
		{Statuses: []string{"draft", "submitted", "changes_requested", "validated", "rejected", "draft"}},
		{Text: strings.Repeat("t", 201)},
		{Text: "lead\x00"},
		{Text: "\xfflead"},
	} {
		_, _, err := f.inv.ListUseCases(ctx, f.alex, filter, nil, 50)
		refused(t, err, inventory.Invalid)
	}

	leave, err := inventory.OccupySearches(f.inv, f.alex.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer leave()
	_, _, err = f.inv.ListUseCases(ctx, f.alex, inventory.UseCaseFilter{Text: "lead"}, nil, 50)
	refused(t, err, inventory.Busy)
	if _, _, err := f.inv.ListUseCases(ctx, f.alex, inventory.UseCaseFilter{Statuses: []string{"draft"}}, nil, 50); err != nil {
		t.Errorf("a list without a search: %v", err)
	}
}
