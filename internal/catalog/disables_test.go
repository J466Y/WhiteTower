package catalog_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// enable enables an entry for the agent: the person given requests it, and
// Adam, who has no part in the agent, approves.
func (f *fixture) enable(t *testing.T, requester auth.Principal, agent uuid.UUID, entry catalog.EntrySelector) {
	t.Helper()
	ctx := context.Background()
	r, err := f.cat.RequestTooling(ctx, requester, agent, entry, "Needed.")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.cat.ApproveToolingRequest(ctx, f.adam, agent, r.ID, ""); err != nil {
		t.Fatal(err)
	}
}

func TestADisableTakesEffectAtOnceAndAsksForANewRequest(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	issue := f.tool(t, "githubcopilot/create_issue")
	gh := catalog.EntrySelector{Type: "server", ID: *issue.Server}
	gpt := catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}
	// A request for the server, made before the tool is enabled and then
	// disabled, which its approval must not undo.
	toServer, err := f.cat.RequestTooling(ctx, olivia, f.agent, gh, "Files issues.")
	if err != nil {
		t.Fatal(err)
	}
	f.enable(t, olivia, f.agent, toolOf(issue))
	f.enable(t, olivia, f.agent, gpt)
	f.clk.Advance(time.Hour)
	got, err := f.cat.DisableTooling(ctx, olivia, f.agent, []catalog.EntrySelector{gh, gpt, toolOf(f.tool(t, "provider.openai/web_search"))}, "Filed in the wrong repository.")
	if err != nil {
		t.Fatal(err)
	}
	want := []catalog.EntryRef{{Type: "tool", ID: issue.ID, Key: issue.Key}, {Type: "model", ID: gpt.ID, Key: "openai/gpt-4o"}}
	if !slices.Equal(got, want) {
		t.Fatalf("disabled %+v, want %+v", got, want)
	}
	var disabledBy uuid.UUID
	var disabledAt time.Time
	if err := f.pool.QueryRow(ctx, `SELECT disabled_by, disabled_at FROM whitetower.agent_tooling WHERE tool_id = $1`, issue.ID).Scan(&disabledBy, &disabledAt); err != nil {
		t.Fatal(err)
	}
	if disabledBy != uuid.MustParse(olivia.ID) || !disabledAt.Equal(epoch.Add(time.Hour)) {
		t.Fatalf("disabled by %s at %s", disabledBy, disabledAt)
	}
	events := f.events(t, "whitetower.tooling.disabled.v1")
	if len(events) != 1 || events[0].Subject != f.agent.String() || events[0].Data.Reason != "Filed in the wrong repository." ||
		events[0].Data.Actor["type"] != "human" || events[0].Data.Actor["id"] != olivia.ID || len(events[0].Data.Entries) != 2 ||
		events[0].Data.Entries[0].Key != issue.Key || events[0].Data.Entries[1].Key != "openai/gpt-4o" {
		t.Fatalf("disabled events %+v", events)
	}
	// What is not enabled is left out, and a disable that disables nothing
	// records nothing.
	if again, err := f.cat.DisableTooling(ctx, olivia, f.agent, []catalog.EntrySelector{gpt}, "Again."); err != nil || len(again) != 0 {
		t.Fatalf("a second disable %+v %v", again, err)
	}
	if n := len(f.events(t, "whitetower.tooling.disabled.v1")); n != 1 {
		t.Fatalf("%d disabled events, want 1", n)
	}

	// The request made before the disable enables nothing: enabling again
	// needs a new request.
	_, err = f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, toServer.ID, "")
	refused(t, err, catalog.Conflict)
	if _, err := f.cat.DeclineToolingRequest(ctx, f.adam, f.agent, toServer.ID, "Ask again."); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(time.Minute)
	again, err := f.cat.RequestTooling(ctx, olivia, f.agent, gh, "Fixed the repository.")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, again.ID, ""); err != nil || len(got.Enabled) != 1 || got.Enabled[0].ID != issue.ID {
		t.Fatalf("a new request after the disable: %+v %v", got, err)
	}
}

func TestADisableIsRefusedWithItsReasonAndAllowedToWhoeverMayRestrict(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	dave := f.person(t, "Dave Delegate", "owner")
	f.own(t, f.agent, olivia, "primary", false)
	f.own(t, f.agent, dave, "delegate", false)
	gpt := catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}
	breakglass, unscoped := f.adam, olivia
	breakglass.IsBreakglass = true
	unscoped.Scopes = []string{string(authz.PermissionCatalogView)}
	tooMany := make([]catalog.EntrySelector, catalog.MaxDisableEntries+1)
	for i := range tooMany {
		tooMany[i] = gpt
	}
	for _, tt := range []struct {
		name    string
		caller  auth.Principal
		agent   uuid.UUID
		entries []catalog.EntrySelector
		reason  string
		kind    catalog.RefusalKind
	}{
		{"an owner of another agent", f.person(t, "Bob Owner", "owner"), f.agent, []catalog.EntrySelector{gpt}, "No.", catalog.Forbidden},
		{"an auditor", f.person(t, "Ann Auditor", "auditor"), f.agent, []catalog.EntrySelector{gpt}, "No.", catalog.Forbidden},
		{"the steering committee", f.person(t, "Steve Steering", "steering"), f.agent, []catalog.EntrySelector{gpt}, "No.", catalog.Forbidden},
		{"a break-glass session", breakglass, f.agent, []catalog.EntrySelector{gpt}, "No.", catalog.Forbidden},
		{"a token without tooling.disable", unscoped, f.agent, []catalog.EntrySelector{gpt}, "No.", catalog.Forbidden},
		{"a disable without a reason", olivia, f.agent, []catalog.EntrySelector{gpt}, "", catalog.Invalid},
		{"a disable of nothing", olivia, f.agent, nil, "No.", catalog.Invalid},
		{"a disable of too many entries", olivia, f.agent, tooMany, "No.", catalog.Invalid},
		{"an entry of no kind", olivia, f.agent, []catalog.EntrySelector{{Type: "agent", ID: gpt.ID}}, "No.", catalog.Invalid},
		{"an agent that does not exist", olivia, uuid.New(), []catalog.EntrySelector{gpt}, "No.", catalog.NotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.cat.DisableTooling(ctx, tt.caller, tt.agent, tt.entries, tt.reason)
			refused(t, err, tt.kind)
		})
	}
	if n := len(f.events(t, "whitetower.tooling.disabled.v1")); n != 0 {
		t.Fatalf("%d disabled events", n)
	}
	// Whoever may restrict disables: a delegate, the advisory committee, an
	// operator, and an operator's service account.
	sa := f.serviceAccount(t, "operator")
	for _, caller := range []auth.Principal{dave, f.adam, f.person(t, "Omar Operator", "operator"), sa} {
		f.enable(t, olivia, f.agent, gpt)
		got, err := f.cat.DisableTooling(ctx, caller, f.agent, []catalog.EntrySelector{gpt}, "Restricted.")
		if err != nil || len(got) != 1 {
			t.Fatalf("a disable by %s: %+v %v", caller.Name, got, err)
		}
	}
	events := f.events(t, "whitetower.tooling.disabled.v1")
	if len(events) != 4 || events[3].Data.Actor["type"] != "service_account" || events[3].Data.Actor["id"] != sa.ID {
		t.Fatalf("disabled events %+v", events)
	}
}

// A disable refuses whoever and whatever it can before it takes any lock:
// while another session holds every enabled row, each refused disable gets its
// refusal at once, and an allowed one waits for the rows (the design of the
// halt path, section 2).
func TestARefusedDisableTakesNoLock(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	gpt := []catalog.EntrySelector{{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}}
	f.enable(t, olivia, f.agent, gpt[0])
	impatient := f.impatient(t)
	f.holding(t, "SELECT 1 FROM whitetower.agent_tooling FOR UPDATE")
	for _, tt := range []struct {
		name   string
		caller auth.Principal
		reason string
		kind   catalog.RefusalKind
	}{
		{"an owner of another agent", f.person(t, "Bob Owner", "owner"), "No.", catalog.Forbidden},
		{"an auditor", f.person(t, "Ann Auditor", "auditor"), "No.", catalog.Forbidden},
		{"a disable without a reason", olivia, " ", catalog.Invalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := impatient.DisableTooling(ctx, tt.caller, f.agent, gpt, tt.reason)
			refused(t, err, tt.kind)
		})
	}
	var pgErr *pgconn.PgError
	if _, err := impatient.DisableTooling(ctx, olivia, f.agent, gpt, "Restricted."); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Errorf("an allowed disable: got %v, want a lock timeout", err)
	}
}
