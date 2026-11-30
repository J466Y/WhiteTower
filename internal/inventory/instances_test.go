package inventory_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// The instances that serve an agent come the latest connection first, those
// that connected at the same time by ID, one page at a time, each with what
// it applies of the agent. The instances of another agent stay out.
func TestTheInstancesOfAnAgentComeTheLatestConnectionFirst(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a, other := f.propose(t, "invoice-triage"), f.propose(t, "invoice-reader")
	oldest := f.instance(t, a.ID, moduleInstance{connectedAt: epoch.Add(-3 * time.Hour), host: "node-1"})
	earlier := f.instance(t, a.ID, moduleInstance{connectedAt: epoch.Add(-time.Hour), status: "disconnected"})
	later := f.instance(t, a.ID, moduleInstance{connectedAt: epoch.Add(-time.Hour), moduleStatus: "pending"})
	f.instance(t, other.ID, moduleInstance{connectedAt: epoch})
	f.set(t, `UPDATE whitetower.instance_agents SET active_bundle_version = 7, observed_state_version = 12 WHERE instance_id = $1`, oldest)

	page, more, err := f.inv.Instances(ctx, f.olivia, a.ID, nil, 2)
	if err != nil || !more || len(page) != 2 || page[0].ID != later || page[1].ID != earlier {
		t.Fatalf("first page %+v, more %v, %v; want %s and %s", page, more, err, later, earlier)
	}
	if page[1].Status != "disconnected" || page[1].DisconnectedAt == nil || page[1].Host != "" ||
		page[1].ActiveBundleVersion != nil || page[1].ObservedStateVersion != nil {
		t.Errorf("a disconnected instance: %+v", page[1])
	}
	page, more, err = f.inv.Instances(ctx, f.olivia, a.ID, &inventory.InstancePosition{ConnectedAt: page[1].ConnectedAt, ID: page[1].ID}, 2)
	if err != nil || more || len(page) != 1 || page[0].ID != oldest {
		t.Fatalf("last page %+v, more %v, %v; want %s", page, more, err, oldest)
	}
	got := page[0]
	if got.ModuleSlug != "m-"+got.ModuleID.String() || got.InstanceKey != "pod-"+oldest.String() || got.Host != "node-1" ||
		got.ModuleVersion != "1.0.0" || got.ContractVersion != "v1alpha1" || got.Status != "connected" ||
		!got.ConnectedAt.Equal(epoch.Add(-3*time.Hour)) || !got.LastSeenAt.Equal(epoch.Add(-3*time.Hour)) || got.DisconnectedAt != nil ||
		got.ActiveBundleVersion == nil || *got.ActiveBundleVersion != 7 || got.ObservedStateVersion == nil || *got.ObservedStateVersion != 12 {
		t.Errorf("the oldest instance: %+v", got)
	}
	if _, _, err := f.inv.Instances(ctx, f.olivia, a.ID, nil, 201); err == nil {
		t.Error("a page of 201 instances was read")
	}
}

// Whoever may not see an agent lists none of its instances: the user role,
// which sees only active agents, gets for a draft the refusal of an agent
// that does not exist, word for word. Whoever sees the agent lists them.
func TestWhoeverMayNotSeeAnAgentListsNoInstanceOfIt(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	draft := f.propose(t, "invoice-triage")
	f.instance(t, draft.ID, moduleInstance{})
	_, _, hidden := f.inv.Instances(ctx, f.uma, draft.ID, nil, 50)
	_, _, absent := f.inv.Instances(ctx, f.uma, uuid.Must(uuid.NewV7()), nil, 50)
	refused(t, hidden, inventory.NotFound)
	refused(t, absent, inventory.NotFound)
	if hidden.Error() != absent.Error() {
		t.Errorf("a draft: %q; an agent that does not exist: %q", hidden, absent)
	}
	for name, caller := range map[string]auth.Principal{"its owner": f.olivia, "the advisory committee": f.alex, "an operator": f.omar} {
		if list, _, err := f.inv.Instances(ctx, caller, draft.ID, nil, 50); err != nil || len(list) != 1 {
			t.Errorf("%s lists %v, %v", name, list, err)
		}
	}

	active := f.inState(t, "invoice-reader", "active")
	f.instance(t, active.ID, moduleInstance{})
	if list, _, err := f.inv.Instances(ctx, f.uma, active.ID, nil, 50); err != nil || len(list) != 1 {
		t.Errorf("a user lists the instances of an active agent: %v, %v", list, err)
	}
}
