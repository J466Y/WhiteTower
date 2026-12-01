package inventory

import (
	"context"
	"slices"

	"github.com/J466Y/WhiteTower/internal/inventory/inventorydb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// exportsAtOnce bounds the exports that run at once on a replica; a caller
// runs one at a time. An export reads one batch at a time, so each holds at
// most one connection of the pool, and only while it reads.
const exportsAtOnce = 4

// exportFormats are the formats of an export.
var exportFormats = []string{"csv", "json"}

// AgentExport walks every agent that a filter selects, by slug, a batch at a
// time, for an export of the inventory (INV-09). Each batch is read afresh,
// in a read of its own without a lock, with the visibility of the caller, so
// that the export holds nothing between two batches, while its client reads:
// an agent that leaves the caller's sight during the export is no longer
// exported. Close lets the caller out of the gate of exports.
type AgentExport struct {
	inv   *Inventory
	query agentQuery
	after string
	done  bool
	leave func()
}

// Export starts an export of the agents that the filter selects, as the
// caller may see them, in the format given, csv or json, with the names of
// people or without them (pseudonymize). It checks the filter and the format
// from what they hold alone, then lets the caller in through the gate of
// exports, before it reads any agent.
func (inv *Inventory) Export(ctx context.Context, caller auth.Principal, f AgentFilter, format string, pseudonymize bool) (*AgentExport, error) {
	q, err := f.query(caller)
	if err != nil {
		return nil, err
	}
	if err := oneOf("format", format, exportFormats); err != nil {
		return nil, err
	}
	leave, err := inv.exports.enter(caller.ID)
	if err != nil {
		return nil, err
	}
	return &AgentExport{inv: inv, query: q, leave: leave}, nil
}

// Next returns the next agents that the export selects, with their coverage
// levels, at most scanBatch of them, or none once every agent is exported.
// With a filter by coverage, it reads on until a batch holds an agent at a
// level asked for, or the agents end.
func (e *AgentExport) Next(ctx context.Context) ([]Agent, error) {
	for !e.done {
		rows, err := e.inv.agentRows(ctx, e.query, e.after, scanBatch)
		if err != nil {
			return nil, err
		}
		e.done = len(rows) < scanBatch
		if len(rows) == 0 {
			break
		}
		e.after = rows[len(rows)-1].Slug
		levels, err := e.inv.rowLevels(ctx, rows)
		if err != nil {
			return nil, err
		}
		if len(e.query.coverage) > 0 {
			rows = slices.DeleteFunc(rows, func(r inventorydb.WhitetowerAgent) bool {
				return !slices.Contains(e.query.coverage, levels[r.ID])
			})
		}
		if len(rows) > 0 {
			return e.inv.leveled(ctx, rows, levels)
		}
	}
	return nil, nil
}

// Close ends the export, and lets the caller out of the gate of exports. It
// may run more than once.
func (e *AgentExport) Close() { e.leave() }
