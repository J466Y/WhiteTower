package inventory_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/inventory"
)

// credential gives the agent a credential of its own, as plan P1-05 will, in
// the status given, last used at the time given and expiring at the time
// given, never when zero. It returns the credential's ID.
func (f *fixture) credential(t *testing.T, agentID uuid.UUID, status string, lastUsed, expires time.Time) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	var revoked *time.Time
	var reason *string
	if status == "revoked" {
		revoked, reason = &epoch, new("revoked")
	}
	f.set(t, `INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint,
		  environment, status, created_by, created_at, expires_at, revoked_at, revocation_reason, last_used_at)
		VALUES ($1, $2, $3, '{"kty": "OKP", "crv": "Ed25519", "x": "unchecked"}', 'EdDSA', $3, 'production', $4, $5, $6, $7,
		  $8, $9, $10)`,
		id, agentID, thumbprintOf(id), status, uuid.MustParse(f.omar.ID), epoch.Add(-365*day), optionalTime(expires), revoked,
		reason, optionalTime(lastUsed))
	return id
}

// thumbprintOf is a thumbprint, unique to the ID given, of the form that the
// database requires of a credential's.
func thumbprintOf(id uuid.UUID) string {
	return strings.ReplaceAll(id.String(), "-", "") + "AAAAAAAAAAA"
}

// optionalTime is nil for the zero time.
func optionalTime(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	return &at
}

// moduleInstance is an instance of a module of its own, as plan P1-07 will
// record it.
type moduleInstance struct {
	moduleStatus string    // approved when empty
	capability   string    // enforcement-point when empty
	status       string    // connected when empty
	host         string    // none when empty
	connectedAt  time.Time // an hour before the clock's start when zero
}

// instance registers a module and an instance of it that serves the agent,
// and returns the instance's ID.
func (f *fixture) instance(t *testing.T, agentID uuid.UUID, in moduleInstance) uuid.UUID {
	t.Helper()
	if in.moduleStatus == "" {
		in.moduleStatus = "approved"
	}
	if in.capability == "" {
		in.capability = "enforcement-point"
	}
	if in.status == "" {
		in.status = "connected"
	}
	if in.connectedAt.IsZero() {
		in.connectedAt = epoch.Add(-time.Hour)
	}
	module, id := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	operator := uuid.MustParse(f.omar.ID)
	var approvedBy, revokedBy *uuid.UUID
	var approvedAt, revokedAt, disconnectedAt *time.Time
	if in.moduleStatus != "pending" {
		approvedBy, approvedAt = &operator, &in.connectedAt
	}
	if in.moduleStatus == "revoked" {
		revokedBy, revokedAt = &operator, &in.connectedAt
	}
	if in.status == "disconnected" {
		disconnectedAt = &in.connectedAt
	}
	f.set(t, `INSERT INTO whitetower.modules (id, slug, identity, agents, registered_by, registered_at, updated_at)
		VALUES ($1, 'm-' || $2, 'module', 'bound', $3, $4, $4)`, module, module.String(), operator, in.connectedAt)
	f.set(t, `INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, vendor, capabilities,
		  contract_versions, emits, status, uploaded_by, uploaded_at)
		VALUES ($1, $2, sha256(convert_to('{}', 'UTF8')), convert_to('{}', 'UTF8'), '1.0.0', 'Example', ARRAY[$3],
		  '{v1alpha1}', '{}', 'pending', $4, $5)`, uuid.Must(uuid.NewV7()), module, in.capability, operator, in.connectedAt)
	if approvedAt != nil {
		f.set(t, `UPDATE whitetower.module_manifests SET status = 'approved', decided_by = $2, decided_at = $3 WHERE module_id = $1`,
			module, approvedBy, approvedAt)
		f.set(t, `UPDATE whitetower.modules SET status = 'approved', approved_by = $2, approved_at = $3 WHERE id = $1`,
			module, approvedBy, approvedAt)
	}
	if revokedAt != nil {
		f.set(t, `UPDATE whitetower.modules SET status = 'revoked', revoked_by = $2, revoked_at = $3 WHERE id = $1`,
			module, revokedBy, revokedAt)
	}
	f.set(t, `INSERT INTO whitetower.module_instances (id, module_id, instance_key, identity_kind, module_version,
		  contract_version, host, status, lease_ttl_seconds, connected_at, last_seen_at, disconnected_at)
		VALUES ($1, $2, 'pod-' || $3, 'module', '1.0.0', 'v1alpha1', $4, $5, 30, $6, $6, $7)`,
		id, module, id.String(), nonEmpty(in.host), in.status, in.connectedAt, disconnectedAt)
	f.set(t, `INSERT INTO whitetower.instance_agents (instance_id, agent_id) VALUES ($1, $2)`, id, agentID)
	return id
}

// nonEmpty is nil for the empty string.
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// decided records that the instance reported a decision on the agent at the
// time given, as plan P1-07 will.
func (f *fixture) decided(t *testing.T, instanceID, agentID uuid.UUID, at time.Time) {
	t.Helper()
	f.set(t, `INSERT INTO whitetower.instance_agent_decisions (instance_id, agent_id, last_decision_at) VALUES ($1, $2, $3)
		ON CONFLICT (instance_id, agent_id) DO UPDATE SET last_decision_at = EXCLUDED.last_decision_at`, instanceID, agentID, at)
}

// level fails the test unless the agent is at the coverage level given, as an
// operator reads it on its own and in the list of agents, and as another
// domain reads it.
func (f *fixture) level(t *testing.T, agentID uuid.UUID, want string) {
	t.Helper()
	ctx := context.Background()
	if got := f.get(t, agentID).Coverage; got != want {
		t.Errorf("read on its own, the agent is at %s, want %s", got, want)
	}
	page, _, err := f.inv.List(ctx, f.omar, inventory.AgentFilter{}, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(page, func(a inventory.Agent) bool { return a.ID == agentID }); i < 0 || page[i].Coverage != want {
		t.Errorf("in the list, the agent is at %v, want %s", page, want)
	}
	if got, err := f.inv.Coverage(ctx, agentID); err != nil || got != want {
		t.Errorf("for other domains, the agent is at %s, %v; want %s", got, err, want)
	}
}

// Each level is reached and lost (step 8). An agent is at the highest level
// whose own facts hold, whatever holds below it (the maintainer's decision of
// 2026-11-30).
func TestEachCoverageLevelIsReachedAndLost(t *testing.T) {
	f := setup(t)
	a := f.propose(t, "invoice-triage")
	bystander := f.propose(t, "invoice-reader")
	f.level(t, a.ID, inventory.C0)

	credential := f.credential(t, a.ID, "active", epoch.Add(-time.Hour), epoch.Add(time.Second))
	f.level(t, a.ID, inventory.C1)
	ep := f.instance(t, a.ID, moduleInstance{})
	f.level(t, a.ID, inventory.C1) // an enforcement point that reported no decision
	f.decided(t, ep, a.ID, epoch.Add(-time.Minute))
	f.level(t, a.ID, inventory.C2)
	f.covered.set(a.ID, epoch.Add(-day))
	f.level(t, a.ID, inventory.C3)
	f.level(t, bystander.ID, inventory.C0)

	f.covered.set(a.ID, time.Time{})
	f.level(t, a.ID, inventory.C2)
	f.set(t, `UPDATE whitetower.module_instances SET status = 'lost' WHERE id = $1`, ep)
	f.level(t, a.ID, inventory.C1)
	f.set(t, `UPDATE whitetower.machine_credentials SET status = 'revoked', revoked_at = $2, revocation_reason = 'revoked'
		WHERE id = $1`, credential, epoch)
	f.level(t, a.ID, inventory.C0)

	// An enforcement point that authenticates as its module governs an
	// agent that has no credential of its own; a halt covers an agent whose
	// enforcement point is lost since.
	f.set(t, `UPDATE whitetower.module_instances SET status = 'connected' WHERE id = $1`, ep)
	f.level(t, a.ID, inventory.C2)
	f.covered.set(a.ID, epoch)
	f.set(t, `UPDATE whitetower.module_instances SET status = 'lost' WHERE id = $1`, ep)
	f.level(t, a.ID, inventory.C3)
}

// The facts of every level count within the period of the setting
// inventory.coverage_period_days, 90 days by default, on the application's
// clock: one second inside it, and not one second outside it. The setting is
// read at use.
func TestTheFactsOfCoverageCountWithinThePeriod(t *testing.T) {
	f := setup(t)
	start := epoch.Add(-90 * day)
	identified, governed, stoppable := f.propose(t, "a-identified"), f.propose(t, "b-governed"), f.propose(t, "c-stoppable")
	f.credential(t, identified.ID, "active", start.Add(time.Second), time.Time{})
	f.decided(t, f.instance(t, governed.ID, moduleInstance{}), governed.ID, start.Add(time.Second))
	f.covered.set(stoppable.ID, start.Add(time.Second))
	f.level(t, identified.ID, inventory.C1)
	f.level(t, governed.ID, inventory.C2)
	f.level(t, stoppable.ID, inventory.C3)

	f.clk.Advance(2 * time.Second)
	for _, a := range []*inventory.Agent{identified, governed, stoppable} {
		f.level(t, a.ID, inventory.C0)
	}

	f.set(t, `UPDATE whitetower.settings SET value = '91' WHERE key = 'inventory.coverage_period_days'`)
	f.level(t, identified.ID, inventory.C1)
	f.level(t, governed.ID, inventory.C2)
	f.level(t, stoppable.ID, inventory.C3)
}

// A credential that is revoked, expired or never used, and an enforcement
// point that is not connected, not approved, not one, or that reported no
// decision on the agent, give the agent no level.
func TestFactsThatDoNotHoldGiveNoLevel(t *testing.T) {
	f := setup(t)
	recently := epoch.Add(-time.Hour)
	reporting := func(in moduleInstance) func(*testing.T, uuid.UUID) {
		return func(t *testing.T, agent uuid.UUID) { f.decided(t, f.instance(t, agent, in), agent, recently) }
	}
	cases := []struct {
		name string
		give func(*testing.T, uuid.UUID)
	}{
		{"a revoked credential", func(t *testing.T, agent uuid.UUID) { f.credential(t, agent, "revoked", recently, time.Time{}) }},
		{"an expired credential", func(t *testing.T, agent uuid.UUID) { f.credential(t, agent, "active", recently, epoch) }},
		{"a credential never used", func(t *testing.T, agent uuid.UUID) { f.credential(t, agent, "active", time.Time{}, time.Time{}) }},
		{"a credential of a module whose ID is the agent's", func(t *testing.T, agent uuid.UUID) {
			f.set(t, `INSERT INTO whitetower.modules (id, slug, identity, agents, registered_by, registered_at, updated_at)
				VALUES ($1, 'm-' || $2, 'module', 'bound', $3, $4, $4)`, agent, agent.String(), uuid.MustParse(f.omar.ID), epoch)
			id := uuid.Must(uuid.NewV7())
			f.set(t, `INSERT INTO whitetower.machine_credentials (id, module_id, key_id, public_jwk, algorithm, thumbprint,
				  environment, status, created_by, last_used_at)
				VALUES ($1, $2, $3, '{"kty": "OKP", "crv": "Ed25519", "x": "unchecked"}', 'EdDSA', $3, 'production', 'active', $4,
				  $5)`,
				id, agent, thumbprintOf(id), uuid.MustParse(f.omar.ID), recently)
		}},
		{"a disconnected enforcement point", reporting(moduleInstance{status: "disconnected"})},
		{"a lost enforcement point", reporting(moduleInstance{status: "lost"})},
		{"an enforcement point of a module waiting for approval", reporting(moduleInstance{moduleStatus: "pending"})},
		{"an enforcement point of a revoked module", reporting(moduleInstance{moduleStatus: "revoked"})},
		{"a runtime-control module", reporting(moduleInstance{capability: "runtime-control"})},
		{"an enforcement point whose manifest was retired", func(t *testing.T, agent uuid.UUID) {
			id := f.instance(t, agent, moduleInstance{})
			f.set(t, `UPDATE whitetower.module_manifests SET status = 'retired', retired_by = $2, retired_at = $3
				WHERE module_id = (SELECT module_id FROM whitetower.module_instances WHERE id = $1)`,
				id, uuid.MustParse(f.omar.ID), epoch)
			f.decided(t, id, agent, recently)
		}},
		{"an enforcement point that reported no decision", func(t *testing.T, agent uuid.UUID) { f.instance(t, agent, moduleInstance{}) }},
		{"decisions from an enforcement point that serves another agent", func(t *testing.T, agent uuid.UUID) {
			other := f.propose(t, "other-"+agent.String())
			f.decided(t, f.instance(t, other.ID, moduleInstance{}), agent, recently)
		}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := f.propose(t, fmt.Sprintf("agent-%d", i))
			c.give(t, a.ID)
			f.level(t, a.ID, inventory.C0)
		})
	}
}

// Until plan P1-08 implements its interface, no agent reaches C3: with the
// stub that cmd/whitetower wires, an agent that a test double of P1-08 shows
// covered by a drill stays at C2.
func TestNoAgentReachesC3ThroughTheStub(t *testing.T) {
	f := setup(t)
	opts := f.opts
	opts.HaltCoverage = inventory.NoHaltCoverage{}
	stub := inventory.New(opts)
	a := f.propose(t, "invoice-triage")
	f.decided(t, f.instance(t, a.ID, moduleInstance{}), a.ID, epoch)
	f.covered.set(a.ID, epoch)
	if level, err := stub.Coverage(context.Background(), a.ID); err != nil || level != inventory.C2 {
		t.Errorf("through the stub: %s, %v; want C2", level, err)
	}
	f.level(t, a.ID, inventory.C3)
}

// The levels of a page of agents take one question to P1-08's interface,
// with the whole page, rather than one question per agent.
func TestTheLevelsOfAPageAreReadTogether(t *testing.T) {
	f := setup(t)
	var ids []uuid.UUID
	for _, slug := range []string{"a-agent", "b-agent", "c-agent"} {
		ids = append(ids, f.propose(t, slug).ID)
	}
	f.covered.questions()
	if _, _, err := f.inv.List(context.Background(), f.omar, inventory.AgentFilter{}, "", 50); err != nil {
		t.Fatal(err)
	}
	if asked := f.covered.questions(); len(asked) != 1 || !slices.Equal(asked[0], ids) {
		t.Errorf("P1-08's interface was asked %v, want one question with %v", asked, ids)
	}
}

// Another domain that names an agent that does not exist is refused, as a
// read of it is.
func TestTheLevelOfAnAgentThatDoesNotExistIsRefused(t *testing.T) {
	f := setup(t)
	_, err := f.inv.Coverage(context.Background(), uuid.Must(uuid.NewV7()))
	refused(t, err, inventory.NotFound)
}

// A setting inventory.coverage_period_days outside its rules, 1 to 365 days,
// fails the reads that show a level, and no default stands in for it. It
// never rolls a change back: the lifecycle guard, which shows no level,
// still suspends an agent.
func TestACoveragePeriodOutsideItsRulesFailsTheReads(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.inState(t, "invoice-triage", "active")
	for _, value := range []string{`0`, `366`, `-1`, `90.5`, `"90"`, `null`} {
		t.Run(value, func(t *testing.T) {
			f.set(t, `UPDATE whitetower.settings SET value = $1 WHERE key = 'inventory.coverage_period_days'`, value)
			_, getErr := f.inv.Get(ctx, f.omar, a.ID)
			_, _, listErr := f.inv.List(ctx, f.omar, inventory.AgentFilter{}, "", 50)
			_, coverageErr := f.inv.Coverage(ctx, a.ID)
			for _, err := range []error{getErr, listErr, coverageErr} {
				if err == nil || !strings.Contains(err.Error(), "inventory.coverage_period_days") {
					t.Errorf("got %v, want an error that names the setting", err)
				}
			}
		})
	}
	f.setStatus(t, f.olivia, "inactive")
	if err := f.runGuard(t); err != nil {
		t.Fatal(err)
	}
	if got := scalar[string](t, f, `SELECT lifecycle_state || ' ' || suspension_reason FROM whitetower.agents WHERE id = $1`, a.ID); got != "suspended owner_inactive" {
		t.Errorf("the guard left the agent %s", got)
	}
	for _, value := range []string{`1`, `365`} {
		f.set(t, `UPDATE whitetower.settings SET value = $1 WHERE key = 'inventory.coverage_period_days'`, value)
		f.level(t, a.ID, inventory.C0)
	}
}
