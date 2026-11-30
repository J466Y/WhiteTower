package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/inventory/inventorydb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// Instance is a module instance that serves an agent, such as an enforcement
// point. Plan P1-07 records instances, and the inventory only reads them.
type Instance struct {
	ID              uuid.UUID
	ModuleID        uuid.UUID
	ModuleSlug      string
	InstanceKey     string
	ModuleVersion   string
	ContractVersion string
	Host            string // empty when not reported
	// Status is connected, disconnected or lost.
	Status         string
	ConnectedAt    time.Time
	LastSeenAt     time.Time
	DisconnectedAt *time.Time
	// ActiveBundleVersion is the version of the agent's policy bundle that the
	// instance applies, nil while it applies none.
	ActiveBundleVersion *int64
	// ObservedStateVersion is the last governance state version of the agent
	// that the instance applied, nil before the first.
	ObservedStateVersion *int64
}

// InstancePosition is where a page of instances starts: next to the instance
// with this connection time and ID.
type InstancePosition struct {
	ConnectedAt time.Time
	ID          uuid.UUID
}

// Instances returns a page of at most size of the module instances that serve
// an agent that the caller may see, the latest connection first, before the
// position given, and whether more follow.
func (inv *Inventory) Instances(ctx context.Context, caller auth.Principal, agentID uuid.UUID, before *InstancePosition, size int) ([]Instance, bool, error) {
	if size < 1 || size > maxPage {
		return nil, false, fmt.Errorf("a page of %d instances: want 1 to %d", size, maxPage)
	}
	if _, err := inv.find(ctx, caller, agentID); err != nil {
		return nil, false, err
	}
	params := inventorydb.ListAgentInstancesParams{AgentID: agentID, PageLimit: int32(size + 1)} //nolint:gosec // G115: size is at most maxPage
	if before != nil {
		params.BeforeConnected, params.BeforeID = &before.ConnectedAt, &before.ID
	}
	rows, err := inventorydb.New(inv.db).ListAgentInstances(ctx, params)
	if err != nil {
		return nil, false, fmt.Errorf("listing the agent's instances: %w", err)
	}
	more := len(rows) > size
	if more {
		rows = rows[:size]
	}
	instances := make([]Instance, len(rows))
	for i, r := range rows {
		instances[i] = Instance{
			ID: r.ID, ModuleID: r.ModuleID, ModuleSlug: r.ModuleSlug, InstanceKey: r.InstanceKey,
			ModuleVersion: r.ModuleVersion, ContractVersion: r.ContractVersion, Host: deref(r.Host),
			Status: r.Status, ConnectedAt: r.ConnectedAt, LastSeenAt: r.LastSeenAt, DisconnectedAt: r.DisconnectedAt,
			ActiveBundleVersion: r.ActiveBundleVersion, ObservedStateVersion: r.ObservedStateVersion,
		}
	}
	return instances, more, nil
}
