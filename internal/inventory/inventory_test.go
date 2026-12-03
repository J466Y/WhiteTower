package inventory_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/govstate"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

var epoch = time.Date(2026, 10, 19, 9, 0, 0, 0, time.UTC)

// fixture is an inventory on a database of its own, with people who hold the
// roles that the tests need.
type fixture struct {
	database *dbtest.Database
	pool     *db.DB
	// opts are the options of inv, from which a test makes another inventory
	// with one of them changed.
	opts     inventory.Options
	inv      *inventory.Inventory
	clk      *clocktest.Fake
	policies *policies
	halts    *selectorHalts
	tooling  *tooling
	covered  *haltCoverage
	retired  *credentials
	// olivia and otto are owners, alex is on the advisory committee, omar is
	// an operator and uma a user.
	olivia, otto, alex, omar, uma auth.Principal
}

func setup(t *testing.T) *fixture {
	t.Helper()
	database := dbtest.New(t)
	pool := database.Open(t)
	catalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	clk := clocktest.New(epoch)
	active := &policies{active: map[uuid.UUID]bool{}}
	halts := &selectorHalts{labels: map[string]uuid.UUID{}}
	unused := &tooling{unused: map[uuid.UUID][]inventory.UnusedTool{}}
	covered := &haltCoverage{issued: map[uuid.UUID]time.Time{}}
	retired := &credentials{}
	f := &fixture{
		database: database,
		pool:     pool,
		clk:      clk,
		policies: active,
		halts:    halts,
		tooling:  unused,
		covered:  covered,
		retired:  retired,
		opts: inventory.Options{
			DB:            pool,
			Clock:         clk,
			Writer:        audit.NewWriter(catalog, clk),
			Authorizer:    authz.NewAuthorizer(),
			Versions:      govstate.NewVersions(notify.NewMemory(), slog.New(slog.DiscardHandler)),
			Policies:      active,
			SelectorHalts: halts,
			Tooling:       unused,
			HaltCoverage:  covered,
			Credentials:   retired,
			RoleMapping: map[string]string{
				"wt-owner": "owner", "wt-advisory": "advisory", "wt-operator": "operator", "wt-user": "user",
			},
		},
	}
	f.inv = inventory.New(f.opts)
	f.olivia = f.person(t, "Olivia Owner", "owner")
	f.otto = f.person(t, "Otto Owner", "owner")
	f.alex = f.person(t, "Alex Advisory", "advisory")
	f.omar = f.person(t, "Omar Operator", "operator")
	f.uma = f.person(t, "Uma User", "user")
	return f
}

// policies stands for plan P1-06: the agents it holds have an active
// agent-specific policy, and no other agent has one.
type policies struct {
	mu     sync.Mutex
	active map[uuid.UUID]bool
}

func (p *policies) Active(_ context.Context, _ *db.Tx, agentID uuid.UUID) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active[agentID], nil
}

// set gives the agent an active agent-specific policy, or takes it away.
func (p *policies) set(agentID uuid.UUID, active bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[agentID] = active
}

// selectorHalts stands for plan P1-08: each of its active halts covers the
// agents that carry one label.
type selectorHalts struct {
	mu     sync.Mutex
	labels map[string]uuid.UUID // "key=value" to the halt that covers it
}

func (s *selectorHalts) Matching(_ context.Context, _ *db.Tx, attrs govstate.Attributes) ([]uuid.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []uuid.UUID
	for _, k := range slices.Sorted(maps.Keys(attrs.Labels)) {
		if id, ok := s.labels[k+"="+attrs.Labels[k]]; ok {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// issue starts a halt of the agents that carry the label, in place of the
// one that covered them, and returns its ID.
func (s *selectorHalts) issue(label string) uuid.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := uuid.Must(uuid.NewV7())
	s.labels[label] = id
	return id
}

// tooling stands for plan P1-16: the agents it holds have the candidates to
// disable it gives them, and no other agent has any.
type tooling struct {
	mu     sync.Mutex
	unused map[uuid.UUID][]inventory.UnusedTool
}

func (u *tooling) Unused(_ context.Context, _ *db.Tx, agentID uuid.UUID) ([]inventory.UnusedTool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.unused[agentID], nil
}

// set gives the agent the candidates to disable given.
func (u *tooling) set(agentID uuid.UUID, unused ...inventory.UnusedTool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.unused[agentID] = unused
}

// credentials stands for plan P1-05: it records each retirement whose
// credentials it is asked to revoke, with the governance state version that
// its transaction held then, none when it had taken none.
type credentials struct {
	mu      sync.Mutex
	retired []retirement
}

// retirement is a retirement whose credentials were revoked.
type retirement struct {
	agent, by uuid.UUID
	at        time.Time
	version   string
}

func (c *credentials) Retire(ctx context.Context, tx *db.Tx, agentID, by uuid.UUID, at time.Time) error {
	var version string
	if err := tx.QueryRow(ctx, "SELECT coalesce(current_setting('whitetower.governance_version', true), '')").Scan(&version); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = append(c.retired, retirement{agent: agentID, by: by, at: at, version: version})
	return nil
}

// retirements returns the retirements recorded, oldest first.
func (c *credentials) retirements() []retirement {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.retired)
}

// haltCoverage stands for plan P1-08: each agent it holds was covered, each
// of its expected pairs acknowledged within its target, by a halt or a drill
// issued at the time it gives, and no other agent was. It counts how often it
// is asked.
type haltCoverage struct {
	mu     sync.Mutex
	issued map[uuid.UUID]time.Time
	asked  [][]uuid.UUID
}

func (h *haltCoverage) Covered(_ context.Context, _ *db.Tx, agentIDs []uuid.UUID, since time.Time) ([]uuid.UUID, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, slices.Clone(agentIDs))
	var covered []uuid.UUID
	for _, id := range agentIDs {
		if at, ok := h.issued[id]; ok && !at.Before(since) {
			covered = append(covered, id)
		}
	}
	return covered, nil
}

// set records that a halt or a drill issued at the time given covered the
// agent, or forgets that one did when at is zero.
func (h *haltCoverage) set(agentID uuid.UUID, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if at.IsZero() {
		delete(h.issued, agentID)
		return
	}
	h.issued[agentID] = at
}

// questions returns the agents that each question to it named, oldest
// first, and forgets them.
func (h *haltCoverage) questions() [][]uuid.UUID {
	h.mu.Lock()
	defer h.mu.Unlock()
	asked := h.asked
	h.asked = nil
	return asked
}

// person stores a human principal in the IdP group of the role given, and
// returns it as an API caller with that role.
func (f *fixture) person(t *testing.T, name, role string) auth.Principal {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	if _, err := f.pool.Exec(context.Background(),
		`INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name, idp_groups)
		 VALUES ($1, 'human', 'https://idp.example.com', $2, $3, $4)`, id, id.String(), name, []string{"wt-" + role}); err != nil {
		t.Fatal(err)
	}
	return auth.Principal{ID: id.String(), Kind: auth.Human, Name: name, Roles: []string{role}}
}

// useCase creates a use case as the person given.
func (f *fixture) useCase(t *testing.T, by auth.Principal) *inventory.UseCase {
	t.Helper()
	uc, err := f.inv.CreateUseCase(context.Background(), by, inventory.NewUseCase{
		Title:                 "Invoice triage",
		Description:           "Sorts the invoices that suppliers send.",
		BusinessJustification: "Saves the finance team a day a week.",
		DataCategories:        []string{"financial_data"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return uc
}

// proposal is a complete proposal of an agent that the use case justifies.
func proposal(slug string, useCase uuid.UUID) inventory.NewAgent {
	return inventory.NewAgent{
		Slug:               slug,
		Name:               "Invoice triage",
		Description:        "Sorts the invoices that suppliers send.",
		Kind:               "in_house",
		Framework:          "langgraph",
		DeploymentLocation: "eu-west-1",
		Environments:       []string{"production"},
		RiskTier:           "high",
		DataCategories:     []string{"financial_data"},
		UseCaseID:          useCase,
		Labels:             map[string]string{"team": "finance"},
	}
}

// propose proposes an agent as olivia.
func (f *fixture) propose(t *testing.T, slug string) *inventory.Agent {
	t.Helper()
	a, err := f.inv.Propose(context.Background(), f.olivia, proposal(slug, f.useCase(t, f.olivia).ID))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// set changes a row the way a later step of the lifecycle would.
func (f *fixture) set(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// refused fails the test unless err is a refusal of the kind given.
func refused(t *testing.T, err error, kind inventory.RefusalKind) {
	t.Helper()
	var r *inventory.Refusal
	if !errors.As(err, &r) || r.Kind != kind {
		t.Fatalf("got %v, want a refusal of kind %d", err, kind)
	}
}

// event is an audit event as the log stores it.
type event struct {
	subject   *uuid.UUID
	actorType string
	actorID   string
	data      map[string]any
}

// events returns the audit events of the type given, oldest first.
func (f *fixture) events(t *testing.T, eventType string) []event {
	t.Helper()
	rows, err := f.pool.Query(context.Background(),
		`SELECT subject_agent_id, actor_type, coalesce(actor_id, ''), canonical
		 FROM whitetower.audit_events WHERE type = $1 ORDER BY id`, eventType)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []event
	for rows.Next() {
		var e event
		var canonical []byte
		if err := rows.Scan(&e.subject, &e.actorType, &e.actorID, &canonical); err != nil {
			t.Fatal(err)
		}
		var envelope struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(canonical, &envelope); err != nil {
			t.Fatal(err)
		}
		e.data = envelope.Data
		found = append(found, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

// stateVersion returns the governance state version of an agent.
func (f *fixture) stateVersion(t *testing.T, agent uuid.UUID) int64 {
	t.Helper()
	var v int64
	if err := f.pool.QueryRow(context.Background(),
		`SELECT state_version FROM whitetower.governance_state WHERE agent_id = $1`, agent).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDataCategoriesComeFromTheSetting(t *testing.T) {
	f := setup(t)
	categories, err := f.inv.DataCategories(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(categories) != 10 || categories[0] != "public_data" {
		t.Fatalf("got %v, want the ten categories of the setting inventory.data_categories", categories)
	}
}
