package inventory_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// bulkIDs returns the IDs of the agents that bulk inserted, by slug.
func (f *fixture) bulkIDs(t *testing.T) map[string]uuid.UUID {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT slug, id FROM whitetower.agents WHERE slug LIKE 'bulk-%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ids := map[string]uuid.UUID{}
	for rows.Next() {
		var slug string
		var id uuid.UUID
		if err := rows.Scan(&slug, &id); err != nil {
			t.Fatal(err)
		}
		ids[slug] = id
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}

// The filter by coverage selects the agents at one of the levels asked for,
// as each one's level reads now, and shows that level.
func TestTheFilterByCoverageSelectsTheAgentsAtALevelAskedFor(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.threeAgents(t)
	ids := map[string]uuid.UUID{}
	page, _, err := f.inv.List(ctx, f.omar, inventory.AgentFilter{}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range page {
		ids[a.Slug] = a.ID
	}
	f.credential(t, ids["bravo"], "active", epoch.Add(-time.Hour), time.Time{})
	f.covered.set(ids["charlie"], epoch.Add(-time.Hour))
	for _, c := range []struct {
		levels []string
		want   []string
	}{
		{[]string{inventory.C1}, []string{"bravo"}},
		{[]string{inventory.C0, inventory.C3}, []string{"alpha", "charlie"}},
		{[]string{inventory.C2}, nil},
		{[]string{inventory.C0, inventory.C1, inventory.C2, inventory.C3}, []string{"alpha", "bravo", "charlie"}},
	} {
		t.Run(strings.Join(c.levels, "+"), func(t *testing.T) {
			filter := inventory.AgentFilter{Coverage: c.levels}
			if got := f.filtered(t, f.omar, filter, 1); !slices.Equal(got, c.want) {
				t.Errorf("%v: got %v, want %v", c.levels, got, c.want)
			}
			page, _, err := f.inv.List(ctx, f.omar, filter, "", 50)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range page {
				if !slices.Contains(c.levels, a.Coverage) {
					t.Errorf("%s shows %s, which the filter %v did not ask for", a.Slug, a.Coverage, c.levels)
				}
			}
		})
	}
}

// The filter by coverage pages through a few thousand agents (step 9): the
// pages hold every agent at a level asked for, once and in order, for
// whoever sees them all and for whoever sees only the active ones. Each
// page asks P1-08's interface at most five times, each time for the agents
// of one batch of at most 200 that the caller may see.
func TestTheFilterByCoveragePagesThroughAFewThousandAgents(t *testing.T) {
	f := setup(t)
	f.bulk(t)
	ids := f.bulkIDs(t)
	active := map[uuid.UUID]bool{}
	for _, slug := range bulkSlugs(func(i int) bool { return i%3 == 0 }) {
		active[ids[slug]] = true
	}
	for _, slug := range bulkSlugs(func(i int) bool { return i%7 == 0 }) {
		f.covered.set(ids[slug], epoch.Add(-time.Hour))
	}
	for _, c := range []struct {
		name   string
		caller auth.Principal
		want   []string
	}{
		{"every agent", f.omar, bulkSlugs(func(i int) bool { return i%7 == 0 })},
		{"the active ones", f.uma, bulkSlugs(func(i int) bool { return i%7 == 0 && i%3 == 0 })},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for after := ""; ; {
				f.covered.questions()
				page, next, err := f.inv.List(context.Background(), c.caller, inventory.AgentFilter{Coverage: []string{inventory.C3}}, after, 50)
				if err != nil {
					t.Fatal(err)
				}
				asked := f.covered.questions()
				if len(asked) > 5 {
					t.Fatalf("a page asked P1-08's interface %d times, want at most 5", len(asked))
				}
				for _, question := range asked {
					if len(question) > 200 {
						t.Fatalf("a question named %d agents, want at most 200", len(question))
					}
					for _, id := range question {
						if c.caller.ID == f.uma.ID && !active[id] {
							t.Fatalf("a question named an agent that the caller may not see")
						}
					}
				}
				for _, a := range page {
					got = append(got, a.Slug)
				}
				if next == "" {
					break
				}
				after = next
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("got %d agents, want %d", len(got), len(c.want))
			}
		})
	}
}

// A page of the filter by coverage reads at most a thousand agents: when
// none of them is at a level asked for, the page is empty and the next one
// starts after the last agent read. The agents that the caller may not see
// are not read, and count for nothing. A page stops at its size and one
// agent more, after which the next one starts.
func TestAPageOfTheFilterByCoverageReadsAtMostAThousandAgents(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.bulk(t)
	ids := f.bulkIDs(t)
	f.covered.set(ids["bulk-2400"], epoch.Add(-time.Hour))
	c3 := inventory.AgentFilter{Coverage: []string{inventory.C3}}
	after := ""
	for _, want := range []struct {
		slugs []string
		next  string
	}{
		{nil, "bulk-1000"},
		{nil, "bulk-2000"},
		{[]string{"bulk-2400"}, ""},
	} {
		f.covered.questions()
		page, next, err := f.inv.List(ctx, f.omar, c3, after, 50)
		if err != nil {
			t.Fatal(err)
		}
		var slugs []string
		for _, a := range page {
			slugs = append(slugs, a.Slug)
		}
		if !slices.Equal(slugs, want.slugs) || next != want.next {
			t.Errorf("after %q: got %v and %q, want %v and %q", after, slugs, next, want.slugs, want.next)
		}
		if asked := f.covered.questions(); len(asked) > 5 {
			t.Errorf("after %q: P1-08's interface was asked %d times, want at most 5", after, len(asked))
		}
		after = next
	}

	// Whoever sees only the active agents, 800 of them, reads them all in a
	// page.
	page, next, err := f.inv.List(ctx, f.uma, c3, "", 50)
	if err != nil || len(page) != 1 || page[0].Slug != "bulk-2400" || next != "" {
		t.Errorf("whoever sees only active agents: %v, %q, %v; want bulk-2400 alone", page, next, err)
	}

	f.covered.set(ids["bulk-0007"], epoch.Add(-time.Hour))
	f.covered.set(ids["bulk-0010"], epoch.Add(-time.Hour))
	page, next, err = f.inv.List(ctx, f.omar, c3, "", 1)
	if err != nil || len(page) != 1 || page[0].Slug != "bulk-0007" || next != "bulk-0007" {
		t.Errorf("a page of one: %v, %q, %v; want bulk-0007 and a next page after it", page, next, err)
	}
	page, next, err = f.inv.List(ctx, f.omar, c3, next, 1)
	if err != nil || len(page) != 1 || page[0].Slug != "bulk-0010" || next != "bulk-1007" {
		t.Errorf("the next page of one: %v, %q, %v; want bulk-0010, and a next page after the thousand agents read", page, next, err)
	}
}
