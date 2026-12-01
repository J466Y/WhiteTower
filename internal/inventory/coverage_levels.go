package inventory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/inventory/inventorydb"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// The coverage levels, how deeply White Tower governs an agent (INV-08; the
// requirements' glossary, "Coverage level"). An agent is at the highest level
// whose own facts hold, not at the top of a ladder that needs every level
// below it: CAT-08 and the architecture call C0 and C1 the agents without an
// enforcement point, and an enforcement point that serves as a gateway
// authenticates as its module, so an agent that it governs may have no
// credential of its own (the maintainer's decision of 2026-11-30).
const (
	// C0 is an agent declared in the inventory, and nothing more.
	C0 = "C0"
	// C1 is an agent that used an active credential of its own within the
	// period.
	C1 = "C1"
	// C2 is an agent on which a connected enforcement point that serves it
	// reported decisions within the period.
	C2 = "C2"
	// C3 is an agent that a halt or a drill covered within the period, each
	// of its expected pairs acknowledged within its target.
	C3 = "C3"
)

// coverageLevels are the levels, as filters name them.
var coverageLevels = []string{C0, C1, C2, C3}

// HaltCoverage tells which agents a halt or a drill covered, coverage C3: the
// agent had at least one expected pair of instance and agent, and each pair
// was acknowledged within the maximum of its target, 5 seconds for an
// enforcement point (NFR-03) and 10 for a runtime-control module (NFR-23).
// It reads the pairs, never a halt's status (the design of the halt path, in
// plan P1-08's progress notes, section 7). Plan P1-08 implements it.
type HaltCoverage interface {
	// Covered returns which of the agents a halt or a drill issued at or
	// after since covered so, as tx sees them. The reads of agents ask it
	// once for a whole page, a filter by coverage once for each batch of at
	// most 200 agents that it reads, at most five times a page, and an
	// export once for each batch of at most 200 agents, without a lock, so
	// it is a plain read that waits for no lock.
	Covered(ctx context.Context, tx *db.Tx, agentIDs []uuid.UUID, since time.Time) ([]uuid.UUID, error)
}

// NoHaltCoverage answers that no halt or drill covered any agent, until plan
// P1-08 brings them: no agent reaches C3.
type NoHaltCoverage struct{}

// Covered implements HaltCoverage.
func (NoHaltCoverage) Covered(context.Context, *db.Tx, []uuid.UUID, time.Time) ([]uuid.UUID, error) {
	return nil, nil
}

// Coverage returns the coverage level of an agent now (INV-08). The domains
// that act on agents read the level with it: plan P1-16 accepts declared
// tooling only for agents below C2 (CAT-08).
func (inv *Inventory) Coverage(ctx context.Context, agentID uuid.UUID) (string, error) {
	if _, err := inventorydb.New(inv.db).GetAgent(ctx, agentID); err != nil {
		return "", notFound(err, "agent")
	}
	levels, err := inv.levels(ctx, []uuid.UUID{agentID})
	if err != nil {
		return "", err
	}
	return levels[agentID], nil
}

// cover sets the coverage level of the agents, which the reads and what a
// change returns show. A change computes it only once it has committed, so
// that a setting outside its rules never rolls a change back, and the
// lifecycle guard, which shows no level, never reads it.
func (inv *Inventory) cover(ctx context.Context, agents ...*Agent) error {
	ids := make([]uuid.UUID, len(agents))
	for i, a := range agents {
		ids[i] = a.ID
	}
	levels, err := inv.levels(ctx, ids)
	if err != nil {
		return err
	}
	for _, a := range agents {
		a.Coverage = levels[a.ID]
	}
	return nil
}

// levels returns the coverage level of each agent given, in the same
// queries whatever their number: the setting, the facts of C1 and C2, and
// P1-08's answer for C3. It reads without a lock. Every time it compares
// comes from the application's clock.
func (inv *Inventory) levels(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]string, error) {
	levels := make(map[uuid.UUID]string, len(ids))
	for _, id := range ids {
		levels[id] = C0
	}
	if len(ids) == 0 {
		return levels, nil
	}
	err := inv.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := inventorydb.New(tx)
		period, err := coveragePeriodOf(ctx, q)
		if err != nil {
			return err
		}
		now := inv.clk.Now().UTC()
		since := now.Add(-period)
		facts, err := q.CoverageFacts(ctx, inventorydb.CoverageFactsParams{Now: now, Since: since, AgentIds: ids})
		if err != nil {
			return fmt.Errorf("reading the agents' credentials and enforcement points: %w", err)
		}
		covered, err := inv.stoppable.Covered(ctx, tx, ids, since)
		if err != nil {
			return fmt.Errorf("reading the halts and drills that covered the agents: %w", err)
		}
		for _, f := range facts {
			switch {
			case slices.Contains(covered, f.ID):
				levels[f.ID] = C3
			case f.Governed:
				levels[f.ID] = C2
			case f.Identified:
				levels[f.ID] = C1
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return levels, nil
}

// coveragePeriodOf returns the period within which the facts of coverage
// count, from the setting inventory.coverage_period_days, read at use. A day
// is 24 hours. A setting outside the rules that P1-17 registers for it, 1 to
// 365 days, fails the read: no default stands in for it, so that a broken
// setting never makes an agent look more governed than it is.
func coveragePeriodOf(ctx context.Context, q *inventorydb.Queries) (time.Duration, error) {
	var days *int
	if err := setting(ctx, q, "inventory.coverage_period_days", &days); err != nil {
		return 0, err
	}
	if days == nil || *days < 1 || *days > 365 {
		return 0, errors.New("the setting inventory.coverage_period_days must be 1 to 365 days")
	}
	return time.Duration(*days) * 24 * time.Hour, nil
}
