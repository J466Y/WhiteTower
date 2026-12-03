package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/inventory/inventorydb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// The bounds of the costly reads of the inventory, so that no caller can
// hold for long the connections of the pool that every other request needs
// (threat model, T-72).
const (
	// statementTimeout bounds each statement of a filtered read. A search
	// costs, on each agent that it reads, about the length of the text
	// times the length of the pattern, and both come from people.
	statementTimeout = time.Second
	// searchesAtOnce bounds the searches that run at once on a replica; a
	// caller runs one at a time.
	searchesAtOnce = 4
	// scanBatch is how many agents a filter by coverage reads at a time,
	// and asks the levels of together.
	scanBatch = 200
	// scanBudget bounds the agents that a filter by coverage reads for one
	// page: the scale that the MVP must sustain (NFR-07), so that one page
	// covers its whole inventory.
	scanBudget = 1000
)

// The bounds of the API's filters, which the generated server does not
// check.
const (
	maxStatesFilter   = 8
	maxRiskTierFilter = 4
	maxCoverageFilter = 4
	maxLabelFilter    = 16
	maxSearch         = 200
)

// AgentFilter selects the agents of a list (INV-09). An agent is selected
// when every filter given holds; the zero filter selects every agent.
type AgentFilter struct {
	// States are lifecycle states, one of which the agent is in.
	States []string
	// OwnerID is the agent's primary owner or one of its delegates.
	OwnerID *uuid.UUID
	// RiskTiers are risk tiers, one of which the agent has.
	RiskTiers []string
	// Environment is an environment where the agent is deployed.
	Environment string
	// Coverage are coverage levels, one of which the agent is at now.
	Coverage []string
	// Labels are labels, each written key=value, which the agent carries
	// every one of.
	Labels []string
	// UseCaseID is the use case that justifies the agent.
	UseCaseID *uuid.UUID
	// Text is looked for, whatever its case, in the agent's slug, name and
	// description. Spaces around it do not count, and a blank text looks
	// for nothing.
	Text string
}

// agentQuery is a filter that passed its checks, as the query of agents
// takes it.
type agentQuery struct {
	// params are the query's parameters, but for the position and the size
	// of the page.
	params inventorydb.ListAgentsParams
	// coverage are the levels asked for, which the inventory computes once
	// the query has read the agents.
	coverage []string
}

// query checks the filter from what it holds alone, and returns it as the
// query of agents takes it, with the caller's visibility: whoever may see
// only active agents selects no other. A principal or a use case that does
// not exist is no refusal: it selects nothing, so that no filter tells who or
// what exists.
func (f AgentFilter) query(caller auth.Principal) (agentQuery, error) {
	checks := []error{
		someOf("state", f.States, maxStatesFilter, lifecycleStates),
		someOf("riskTier", f.RiskTiers, maxRiskTierFilter, riskTiers),
		someOf("coverage", f.Coverage, maxCoverageFilter, coverageLevels),
		plainText("q", f.Text, maxSearch),
	}
	if f.Environment != "" && !slugPattern.MatchString(f.Environment) {
		checks = append(checks, refuse(Invalid, "environment must have 1 to 63 lowercase letters, digits and inner hyphens"))
	}
	for _, err := range checks {
		if err != nil {
			return agentQuery{}, err
		}
	}
	labels, err := labelFilter(f.Labels)
	if err != nil {
		return agentQuery{}, err
	}
	encoded, err := json.Marshal(labels)
	if err != nil {
		return agentQuery{}, fmt.Errorf("encoding the labels of a filter: %w", err)
	}
	q := agentQuery{params: inventorydb.ListAgentsParams{
		ActiveOnly: !seesAll(caller),
		States:     given(f.States),
		RiskTiers:  given(f.RiskTiers),
		UseCaseID:  f.UseCaseID,
		OwnerID:    f.OwnerID,
		Labels:     encoded,
	}, coverage: f.Coverage}
	if f.Environment != "" {
		q.params.Environment = &f.Environment
	}
	q.params.Pattern = likePattern(f.Text)
	return q, nil
}

// UseCaseFilter selects the use cases of a list. A use case is selected when
// every filter given holds; the zero filter selects every use case.
type UseCaseFilter struct {
	// Statuses are statuses, one of which the use case is in.
	Statuses []string
	// Text is looked for, whatever its case, in the use case's title and
	// description. Spaces around it do not count, and a blank text looks
	// for nothing.
	Text string
}

// params checks the filter from what it holds alone, and returns it as the
// query of use cases takes it, with the caller's visibility: whoever may see
// only active agents selects only the use cases of active agents.
func (f UseCaseFilter) params(caller auth.Principal) (inventorydb.ListUseCasesParams, error) {
	if err := someOf("status", f.Statuses, len(useCaseStatuses), useCaseStatuses); err != nil {
		return inventorydb.ListUseCasesParams{}, err
	}
	if err := plainText("q", f.Text, maxSearch); err != nil {
		return inventorydb.ListUseCasesParams{}, err
	}
	return inventorydb.ListUseCasesParams{
		ActiveOnly: !seesAll(caller),
		Statuses:   given(f.Statuses),
		Pattern:    likePattern(f.Text),
	}, nil
}

// given returns a filter's list of values as the queries take it: nil, for no
// filter, when it holds none, since an empty array would select nothing.
func given(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	return list
}

// labelFilter reads the labels of a filter, each written key=value, as the
// object that an agent's labels contain. A key has the syntax of label keys,
// a value at most the length of a label's, and no key comes twice: two
// values of one key would select nothing.
func labelFilter(list []string) (map[string]string, error) {
	if len(list) > maxLabelFilter {
		return nil, refuse(Invalid, "label takes at most %d values", maxLabelFilter)
	}
	labels := make(map[string]string, len(list))
	for _, l := range list {
		key, value, ok := strings.Cut(l, "=")
		if !ok || !labelKeyPattern.MatchString(key) {
			return nil, refuse(Invalid, "a label filter must be key=value, with a key of 1 to 63 lowercase letters, digits and inner '.', '_', '-' or '/'")
		}
		if err := plainText("the value of label "+key, value, maxLabelValue); err != nil {
			return nil, err
		}
		if _, twice := labels[key]; twice {
			return nil, refuse(Invalid, "label %s is filtered twice", key)
		}
		labels[key] = value
	}
	return labels, nil
}

// likeEscapes escapes what ILIKE reads as a wildcard or as its escape.
var likeEscapes = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// likePattern returns the pattern of ILIKE that finds the text anywhere, as
// it is written, or nil for a blank text.
func likePattern(text string) *string {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	pattern := "%" + likeEscapes.Replace(text) + "%"
	return &pattern
}

// List returns a page of at most size agents that the filter selects, by
// slug, after the slug given, with their coverage levels, and the slug after
// which the next page starts, or "" when no agent follows. Whoever may see
// only active agents sees only those. A search runs through the gate of
// searches, once the filter passed its checks. With a filter by coverage, a
// page can hold fewer agents than size, even none, while more may follow
// (see scan).
func (inv *Inventory) List(ctx context.Context, caller auth.Principal, f AgentFilter, after string, size int) ([]Agent, string, error) {
	if size < 1 || size > maxPage {
		return nil, "", fmt.Errorf("a page of %d agents: want 1 to %d", size, maxPage)
	}
	q, err := f.query(caller)
	if err != nil {
		return nil, "", err
	}
	if q.params.Pattern != nil {
		leave, err := inv.searches.enter(caller.ID)
		if err != nil {
			return nil, "", err
		}
		defer leave()
	}
	if len(q.coverage) > 0 {
		return inv.scan(ctx, q, after, size)
	}
	rows, err := inv.agentRows(ctx, q, after, size+1)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > size {
		rows = rows[:size]
		next = rows[size-1].Slug
	}
	agents, err := inv.assemble(ctx, inventorydb.New(inv.db), rows)
	if err != nil {
		return nil, "", err
	}
	page := make([]*Agent, len(agents))
	for i := range agents {
		page[i] = &agents[i]
	}
	if err := inv.cover(ctx, page...); err != nil {
		return nil, "", err
	}
	return agents, next, nil
}

// scan returns a page of the agents that a query with a filter by coverage
// selects. Levels are computed once the agents are read, so it reads those
// that the rest of the query selects, by slug, a batch of scanBatch at a time,
// asks their levels together, and keeps the agents at a level asked for. It
// stops at a page and one agent more, at the end of the agents, or once it
// has read scanBudget of them: a page then holds fewer agents than size,
// even none, and the next one starts after the last agent read. Only agents
// that the caller may see are read, so what a page costs tells nothing of
// the others.
func (inv *Inventory) scan(ctx context.Context, q agentQuery, after string, size int) ([]Agent, string, error) {
	var kept []inventorydb.WhitetowerAgent
	levels := map[uuid.UUID]string{}
	next, end := "", false
	for read := 0; read < scanBudget && next == "" && !end; {
		rows, err := inv.agentRows(ctx, q, after, scanBatch)
		if err != nil {
			return nil, "", err
		}
		batch, err := inv.rowLevels(ctx, rows)
		if err != nil {
			return nil, "", err
		}
		for _, r := range rows {
			read++
			after = r.Slug
			if !slices.Contains(q.coverage, batch[r.ID]) {
				continue
			}
			if len(kept) == size {
				next = kept[size-1].Slug
				break
			}
			kept = append(kept, r)
			levels[r.ID] = batch[r.ID]
		}
		end = len(rows) < scanBatch
	}
	if next == "" && !end {
		next = after
	}
	agents, err := inv.leveled(ctx, kept, levels)
	return agents, next, err
}

// rowLevels returns the coverage level of each agent that the rows hold, as
// levels does.
func (inv *Inventory) rowLevels(ctx context.Context, rows []inventorydb.WhitetowerAgent) (map[uuid.UUID]string, error) {
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	return inv.levels(ctx, ids)
}

// leveled completes the rows of agents, with the levels already computed.
func (inv *Inventory) leveled(ctx context.Context, rows []inventorydb.WhitetowerAgent, levels map[uuid.UUID]string) ([]Agent, error) {
	agents, err := inv.assemble(ctx, inventorydb.New(inv.db), rows)
	if err != nil {
		return nil, err
	}
	for i := range agents {
		agents[i].Coverage = levels[agents[i].ID]
	}
	return agents, nil
}

// agentRows reads at most limit agents that the query selects, by slug,
// after the slug given, in a transaction whose statements run for at most
// statementTimeout.
func (inv *Inventory) agentRows(ctx context.Context, q agentQuery, after string, limit int) ([]inventorydb.WhitetowerAgent, error) {
	params := q.params
	if after != "" {
		params.After = &after
	}
	params.PageLimit = int32(limit) //nolint:gosec // G115: limit is at most maxPage + 1
	var rows []inventorydb.WhitetowerAgent
	err := inv.bounded(ctx, func(ctx context.Context, q *inventorydb.Queries) error {
		var err error
		if rows, err = q.ListAgents(ctx, params); err != nil {
			return fmt.Errorf("listing agents: %w", err)
		}
		return nil
	})
	return rows, err
}

// bounded runs a filtered read in a transaction whose statements run for at
// most statementTimeout, and refuses it as having run out of time when one
// does.
func (inv *Inventory) bounded(ctx context.Context, read func(ctx context.Context, q *inventorydb.Queries) error) error {
	err := inv.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := inventorydb.New(tx)
		if err := q.LimitStatementTime(ctx, strconv.FormatInt(statementTimeout.Milliseconds(), 10)); err != nil {
			return fmt.Errorf("bounding the read: %w", err)
		}
		return read(ctx, q)
	})
	if timedOut(ctx, err) {
		return refuse(TimedOut, "the list took longer than the server allows: narrow it, then retry")
	}
	return err
}

// timedOut reports whether err is the end of a statement that ran out of the
// time that statementTimeout gives it: SQLSTATE 57014, query_canceled, while
// the request still runs. A request that ends, as when its client goes away,
// cancels its statement with the same code, and is no timeout.
func timedOut(ctx context.Context, err error) bool {
	var pgErr *pgconn.PgError
	return ctx.Err() == nil && errors.As(err, &pgErr) && pgErr.Code == "57014"
}

// gate bounds the costly requests of one kind that run at once on a
// replica: one per caller, and at most limit in all, so that neither one
// caller nor a few hold the connections of the pool.
type gate struct {
	limit int
	// busy is the detail of a refusal at the gate.
	busy    string
	mu      sync.Mutex
	running map[string]bool
}

// searchesBusy is the refusal of the gates of searches and exports.
const searchesBusy = "another of your searches or exports runs, or too many do: retry in a moment"

func newGate(limit int, busy string) *gate {
	return &gate{limit: limit, busy: busy, running: map[string]bool{}}
}

// enter lets the caller in, unless a read of theirs already runs, or the
// replica runs as many as the gate allows. It returns the function that lets
// them out, which may run more than once.
func (g *gate) enter(caller string) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running[caller] || len(g.running) >= g.limit {
		return nil, refuse(Busy, "%s", g.busy)
	}
	g.running[caller] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			delete(g.running, caller)
		})
	}, nil
}
