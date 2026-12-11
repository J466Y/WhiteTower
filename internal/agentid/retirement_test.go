package agentid_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/govstate"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// lifecycle returns the inventory's lifecycle engine, which revokes the
// credentials of an agent that retires through the credentials' hook.
func (f *fixture) lifecycle() *inventory.Inventory {
	return inventory.New(inventory.Options{
		DB: f.pool, Clock: f.clk, Writer: f.opts.Writer, Authorizer: f.opts.Authorizer,
		Versions:      govstate.NewVersions(notify.NewMemory(), slog.New(slog.DiscardHandler)),
		Policies:      inventory.NoAgentPolicies{},
		SelectorHalts: inventory.NoSelectorHalts{},
		HaltCoverage:  inventory.NoHaltCoverage{},
		Credentials:   agentid.NewRetirement(f.opts.Writer, f.opts.Bus, f.opts.Logger),
	})
}

// retire retires the agent as Olivia, at the version it has.
func (f *fixture) retire(ctx context.Context, inv *inventory.Inventory, agent uuid.UUID) error {
	var version int64
	if err := f.pool.QueryRow(ctx, `SELECT version FROM whitetower.agents WHERE id = $1`, agent).Scan(&version); err != nil {
		return err
	}
	_, err := inv.Transition(ctx, f.olivia, agent, version, "retire", "Replaced by a new agent.")
	return err
}

// The plan's step 3: retiring an agent (T14) revokes every credential it
// has, in the transition's transaction, and records the end of each.
func TestARetirementRevokesEveryCredentialOfTheAgent(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	other := f.addAgent(t, "support-bot", "active")
	first, second := f.register(t, f.agent, "production"), f.register(t, f.agent, "non_production")
	gone := f.register(t, f.agent, "production")
	if _, err := f.creds.Revoke(ctx, f.omar, f.agent, gone.Thumbprint); err != nil {
		t.Fatal(err)
	}
	kept := f.register(t, other, "production")
	f.clk.Advance(time.Hour)
	if err := f.retire(ctx, f.lifecycle(), f.agent); err != nil {
		t.Fatal(err)
	}
	list, _, err := f.creds.List(ctx, f.omar, f.agent, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, c := range list {
		reasons[c.Thumbprint] = c.RevocationReason
		if c.Status != "revoked" {
			t.Errorf("%s is %s", c.Thumbprint, c.Status)
		}
		if c.RevocationReason == "agent_retired" &&
			(c.RevokedBy == nil || c.RevokedBy.ID != uuid.MustParse(f.olivia.ID) || !c.RevokedAt.Equal(epoch.Add(time.Hour))) {
			t.Errorf("%s revoked by %+v at %v", c.Thumbprint, c.RevokedBy, c.RevokedAt)
		}
	}
	if reasons[first.Thumbprint] != "agent_retired" || reasons[second.Thumbprint] != "agent_retired" || reasons[gone.Thumbprint] != "revoked" {
		t.Errorf("reasons %v", reasons)
	}
	retired := 0
	for _, e := range f.events(t, "whitetower.credential.revoked.v1") {
		if e.Data.Reason != "agent_retired" {
			continue
		}
		retired++
		if e.Subject != f.agent.String() || e.Data.Actor["type"] != "human" || e.Data.Actor["id"] != f.olivia.ID ||
			(e.Data.Thumbprint != first.Thumbprint && e.Data.Thumbprint != second.Thumbprint) {
			t.Errorf("event %+v", e)
		}
	}
	if retired != 2 {
		t.Errorf("%d revocations recorded for the retirement, want 2", retired)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE thumbprint = $1 AND status = 'active'`, kept.Thumbprint); n != 1 {
		t.Error("the retirement revoked another agent's credential")
	}
}

// Plan P1-05, decision 7b: a registration that races a retirement is
// refused, or revoked by it, and never left active. Both take the agent's
// credential lock, in turn: the one that asked first goes first.
func TestARegistrationThatRacesARetirementIsNeverLeftActive(t *testing.T) {
	for name, registrationFirst := range map[string]bool{"the registration first": true, "the retirement first": false} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			inv := f.lifecycle()
			release := f.holding(t, advisoryLock(f.agent))
			registered, retired := make(chan error, 1), make(chan error, 1)
			register := func() {
				_, err := f.creds.Register(ctx, f.olivia, f.agent, newKey(t).input(), "production", nil)
				registered <- err
			}
			retire := func() { retired <- f.retire(ctx, inv, f.agent) }
			if registrationFirst {
				go register()
				f.awaitLockWaits(t, 1)
				go retire()
			} else {
				go retire()
				f.awaitLockWaits(t, 1)
				go register()
			}
			f.awaitLockWaits(t, 2)
			release()
			if err := <-retired; err != nil {
				t.Fatalf("the retirement: %v", err)
			}
			regErr := <-registered
			if registrationFirst {
				if regErr != nil {
					t.Fatalf("the registration: %v", regErr)
				}
				if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE agent_id = $1 AND revocation_reason = 'agent_retired'`, f.agent); n != 1 {
					t.Errorf("%d credentials revoked by the retirement, want the one registered", n)
				}
			} else {
				refusedWith(t, "the registration", regErr, agentid.Conflict)
			}
			if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE agent_id = $1 AND status = 'active'`, f.agent); n != 0 {
				t.Errorf("%d credentials of the retired agent are active", n)
			}
		})
	}
}

// The design of the halt path, section 2: a retirement that waits for the
// agent's credential lock does not hold the version counter, which it takes
// only afterwards, so that no halt queues behind its wait.
func TestARetirementTakesTheCredentialLockBeforeTheVersionCounter(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	release := f.holding(t, advisoryLock(f.agent))
	retired := make(chan error, 1)
	go func() { retired <- f.retire(ctx, f.lifecycle(), f.agent) }()
	f.awaitLockWaits(t, 1)
	err := f.impatientPool(t).InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		_, err := tx.Exec(ctx, "SELECT whitetower.next_governance_version()")
		return err
	})
	if err != nil {
		t.Fatalf("the version counter while the retirement waits for the credential lock: %v", err)
	}
	release()
	if err := <-retired; err != nil {
		t.Fatal(err)
	}
}
