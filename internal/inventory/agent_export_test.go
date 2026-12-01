package inventory_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// exported returns the slugs of every agent that an export of the filter
// gives the caller, and checks that each batch holds at most 200 agents.
func (f *fixture) exported(t *testing.T, caller auth.Principal, filter inventory.AgentFilter) []string {
	t.Helper()
	ctx := context.Background()
	export, err := f.inv.Export(ctx, caller, filter, "csv", false)
	if err != nil {
		t.Fatal(err)
	}
	defer export.Close()
	var slugs []string
	for {
		batch, err := export.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(batch) == 0 {
			return slugs
		}
		if len(batch) > 200 {
			t.Fatalf("a batch of %d agents, want at most 200", len(batch))
		}
		for _, a := range batch {
			if a.Coverage == "" {
				t.Fatalf("%s has no coverage level", a.Slug)
			}
			slugs = append(slugs, a.Slug)
		}
	}
}

// An export walks a few thousand agents (step 9), a batch at a time: every
// agent that the filter selects and the caller may see, once and in order,
// with its coverage level, a filter by coverage included.
func TestAnExportWalksEveryAgentThatTheFilterSelects(t *testing.T) {
	f := setup(t)
	f.bulk(t)
	ids := f.bulkIDs(t)
	for _, slug := range bulkSlugs(func(i int) bool { return i%7 == 0 }) {
		f.covered.set(ids[slug], epoch.Add(-time.Hour))
	}
	for _, c := range []struct {
		name   string
		caller auth.Principal
		filter inventory.AgentFilter
		want   []string
	}{
		{"every agent", f.omar, inventory.AgentFilter{}, bulkSlugs(func(int) bool { return true })},
		{"the active ones", f.uma, inventory.AgentFilter{}, bulkSlugs(func(i int) bool { return i%3 == 0 })},
		{"high risk", f.omar, inventory.AgentFilter{RiskTiers: []string{"high"}}, bulkSlugs(func(i int) bool { return i%4 == 2 })},
		{
			"active at C3", f.uma,
			inventory.AgentFilter{Coverage: []string{inventory.C3}},
			bulkSlugs(func(i int) bool { return i%3 == 0 && i%7 == 0 }),
		},
		{"a text of none", f.omar, inventory.AgentFilter{Text: "nothing of the kind"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := f.exported(t, c.caller, c.filter); !slices.Equal(got, c.want) {
				t.Errorf("got %d agents, want %d", len(got), len(c.want))
			}
		})
	}
}

// Each batch of an export is read afresh, with the caller's visibility: an
// agent that leaves the caller's sight during the export is no longer
// exported.
func TestAnExportReadsEachBatchWithTheCallersVisibility(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.bulk(t)
	export, err := f.inv.Export(ctx, f.uma, inventory.AgentFilter{}, "json", true)
	if err != nil {
		t.Fatal(err)
	}
	defer export.Close()
	first, err := export.Next(ctx)
	if err != nil || len(first) != 200 || first[199].Slug != "bulk-0600" {
		t.Fatalf("the first batch: %d agents, %v", len(first), err)
	}
	f.set(t, `UPDATE whitetower.agents SET lifecycle_state = 'suspended', suspended_from = 'active',
		suspension_reason = 'manual', suspended_at = $1 WHERE slug = 'bulk-0603'`, epoch)
	second, err := export.Next(ctx)
	if err != nil || len(second) == 0 || second[0].Slug != "bulk-0606" {
		t.Fatalf("the second batch: %v, %v; want it to start at bulk-0606", second, err)
	}
}

// An export is refused before it reads anything when its filter or its
// format is malformed, and a refused export leaves the gate of exports as it
// was.
func TestAMalformedExportIsRefused(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, c := range []struct {
		filter inventory.AgentFilter
		format string
	}{
		{inventory.AgentFilter{States: []string{"paused"}}, "csv"},
		{inventory.AgentFilter{Labels: []string{"team"}}, "json"},
		{inventory.AgentFilter{}, "xml"},
		{inventory.AgentFilter{}, ""},
	} {
		_, err := f.inv.Export(ctx, f.omar, c.filter, c.format, false)
		refused(t, err, inventory.Invalid)
	}
	export, err := f.inv.Export(ctx, f.omar, inventory.AgentFilter{}, "csv", false)
	if err != nil {
		t.Fatalf("an export after refused ones: %v", err)
	}
	export.Close()
}

// An export goes through the gate of exports until it is closed: a caller
// runs one export at a time, and a replica four, beyond which an export is
// refused at once, for the caller to retry. Closing an export twice frees
// one place only.
func TestExportsGoThroughTheGateOfExports(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	open := func(p auth.Principal) *inventory.AgentExport {
		t.Helper()
		export, err := f.inv.Export(ctx, p, inventory.AgentFilter{}, "csv", false)
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		return export
	}
	olivia := open(f.olivia)
	_, err := f.inv.Export(ctx, f.olivia, inventory.AgentFilter{}, "json", true)
	refused(t, err, inventory.Busy)
	if _, _, err := f.inv.List(ctx, f.olivia, inventory.AgentFilter{Text: "invoice"}, "", 50); err != nil {
		t.Errorf("a search beside an export: %v", err)
	}
	for _, p := range []auth.Principal{f.otto, f.alex, f.omar} {
		open(p)
	}
	_, err = f.inv.Export(ctx, f.uma, inventory.AgentFilter{}, "csv", false)
	refused(t, err, inventory.Busy)
	olivia.Close()
	open(f.uma)
	olivia.Close()
	_, err = f.inv.Export(ctx, f.olivia, inventory.AgentFilter{}, "csv", false)
	refused(t, err, inventory.Busy)
}

// An export is recorded in the audit log before it reads any agent, with
// its format, whether it leaves names out, and its filters: states, risk
// tiers, coverage levels and IDs in clear, and what the caller typed freely
// only by its SHA-256, which the event never holds in clear (NFR-20). A
// refused export records nothing.
func TestAnExportIsRecordedBeforeItReadsAnyAgent(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	useCase := f.threeAgents(t)
	otto := uuid.MustParse(f.otto.ID)
	filter := inventory.AgentFilter{
		States: []string{"draft", "active"}, OwnerID: &otto, RiskTiers: []string{"high"}, Environment: "production",
		Coverage: []string{inventory.C0}, Labels: []string{"team=finance", "tier=gold"}, UseCaseID: &useCase,
		Text: "  Confidential Project  ",
	}
	_, err := f.inv.Export(ctx, f.omar, inventory.AgentFilter{States: []string{"paused"}}, "csv", false)
	refused(t, err, inventory.Invalid)
	export, err := f.inv.Export(ctx, f.omar, filter, "json", true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.inv.Export(ctx, f.omar, filter, "json", true)
	refused(t, err, inventory.Busy)
	events := f.events(t, "whitetower.inventory.exported.v1")
	if len(events) != 1 {
		t.Fatalf("%d events before the export read anything, want 1", len(events))
	}
	e := events[0]
	sha := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	want := map[string]any{
		"actor": map[string]any{"type": "human", "id": f.omar.ID}, "format": "json", "pseudonymize": true,
		"filters": map[string]any{
			"states": []any{"draft", "active"}, "risk_tiers": []any{"high"}, "coverage": []any{"C0"},
			"owner_id": f.otto.ID, "use_case_id": useCase.String(), "environment_sha256": sha("production"),
			"labels_sha256": []any{sha("team=finance"), sha("tier=gold")}, "text_sha256": sha("Confidential Project"),
		},
	}
	if e.subject != nil || e.actorType != "human" || e.actorID != f.omar.ID || !reflect.DeepEqual(e.data, want) {
		t.Errorf("the event: %+v\nwant data %v", e, want)
	}
	raw, err := json.Marshal(e.data)
	if err != nil {
		t.Fatal(err)
	}
	for _, typed := range []string{"production", "finance", "gold", "Confidential"} {
		if strings.Contains(string(raw), typed) {
			t.Errorf("the event holds %q in clear: %s", typed, raw)
		}
	}
	export.Close()

	plain, err := f.inv.Export(ctx, f.uma, inventory.AgentFilter{}, "csv", false)
	if err != nil {
		t.Fatal(err)
	}
	plain.Close()
	events = f.events(t, "whitetower.inventory.exported.v1")
	if len(events) != 2 || !reflect.DeepEqual(events[1].data["filters"], map[string]any{}) || events[1].data["format"] != "csv" {
		t.Errorf("an export without filters: %+v", events)
	}
}

// An export that cannot be recorded is refused, and leaves the gate of
// exports as it was.
func TestAnExportThatCannotBeRecordedIsRefused(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	admin := f.database.Superuser(t)
	if _, err := admin.Exec(ctx, `REVOKE INSERT ON whitetower.audit_events FROM whitetower_runtime`); err != nil {
		t.Fatal(err)
	}
	_, err := f.inv.Export(ctx, f.omar, inventory.AgentFilter{}, "csv", false)
	if r := (*inventory.Refusal)(nil); err == nil || errors.As(err, &r) {
		t.Fatalf("an export that cannot be recorded: %v, want an error that is no refusal", err)
	}
	if _, err := admin.Exec(ctx, `GRANT INSERT ON whitetower.audit_events TO whitetower_runtime`); err != nil {
		t.Fatal(err)
	}
	export, err := f.inv.Export(ctx, f.omar, inventory.AgentFilter{}, "csv", false)
	if err != nil {
		t.Fatalf("once the export can be recorded: %v", err)
	}
	export.Close()
}
