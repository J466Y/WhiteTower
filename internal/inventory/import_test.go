package inventory_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/govstate"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/logging"
)

// importAgent is an agent of an import's file as proposal describes it,
// without its labels, with extra members after those it must give.
func importAgent(slug string, useCase uuid.UUID, extra ...string) string {
	lines := []string{
		"  - slug: " + slug,
		"    name: Invoice triage",
		"    description: Sorts the invoices that suppliers send.",
		"    kind: in_house",
		"    framework: langgraph",
		"    deploymentLocation: eu-west-1",
		"    environments: [production]",
		"    riskTier: high",
		"    dataCategories: [financial_data]",
		"    useCaseId: " + useCase.String(),
	}
	for _, e := range extra {
		lines = append(lines, "    "+e)
	}
	return strings.Join(lines, "\n") + "\n"
}

// importFile is an import's file of the agents given.
func importFile(agents ...string) string {
	return "version: 1\nagents:\n" + strings.Join(agents, "")
}

// allowed is the check of a request that stays allowed throughout.
func allowed(context.Context) error { return nil }

// imports imports the file as the person given, with the inventory given,
// whose request stays allowed throughout.
func imports(inv *inventory.Inventory, by auth.Principal, file string, dryRun bool) (*inventory.ImportResult, error) {
	return inv.Import(context.Background(), by, strings.NewReader(file), dryRun, allowed)
}

// imported imports the file as the person given, and fails the test unless
// the import answers.
func (f *fixture) imported(t *testing.T, by auth.Principal, file string, dryRun bool) []inventory.ImportOutcome {
	t.Helper()
	res, err := imports(f.inv, by, file, dryRun)
	if err != nil {
		t.Fatal(err)
	}
	if res.DryRun != dryRun || len(res.Agents) != strings.Count(file, "  - slug: ") {
		t.Fatalf("a dry run %v of %d agents answered %+v", dryRun, strings.Count(file, "  - slug: "), res)
	}
	return res.Agents
}

// withEmail gives the person the email address that their identity provider
// would.
func (f *fixture) withEmail(t *testing.T, p auth.Principal, email string) {
	t.Helper()
	f.set(t, `UPDATE whitetower.principals SET email = $2 WHERE id = $1`, uuid.MustParse(p.ID), email)
}

// agentBySlug returns the agent with the slug given, as an operator reads it,
// or nil when none has it.
func (f *fixture) agentBySlug(t *testing.T, slug string) *inventory.Agent {
	t.Helper()
	ids := scalar[[]uuid.UUID](t, f, `SELECT coalesce(array_agg(id), '{}') FROM whitetower.agents WHERE slug = $1`, slug)
	if len(ids) == 0 {
		return nil
	}
	return f.get(t, ids[0])
}

// head returns the last governance state version handed out.
func (f *fixture) head(t *testing.T) int64 {
	t.Helper()
	return scalar[int64](t, f, `SELECT version FROM whitetower.governance_head`)
}

// outcome fails the test unless the outcome is the one given for its slug.
func outcome(t *testing.T, got inventory.ImportOutcome, slug, want string) {
	t.Helper()
	if got.Slug != slug || got.Outcome != want {
		t.Fatalf("got %+v, want %s %s", got, slug, want)
	}
	if (got.Outcome == inventory.ImportRefused) != (got.Refusal != nil) || got.Refusal != nil && got.ID != uuid.Nil {
		t.Fatalf("%s: a refusal has a reason and no ID, and nothing else has a reason: %+v", slug, got)
	}
}

func TestAnImportProposesTheAgentsOfItsFileAndOffersTheirOwnership(t *testing.T) {
	f := setup(t)
	uc := f.useCase(t, f.olivia)
	f.withEmail(t, f.olivia, "olivia@example.org")
	f.withEmail(t, f.otto, "otto@example.org")
	file := importFile(
		importAgent("invoice-triage", uc.ID),
		importAgent("contract-review", uc.ID, "ownerEmail: otto@example.org", "labels: {team: legal}", "haltMode: block"),
		importAgent("expense-check", uc.ID, "ownerEmail: olivia@example.org"),
	)
	request := uuid.Must(uuid.NewV7())
	ctx := logging.WithRequest(context.Background(), request.String())
	res, err := f.inv.Import(ctx, f.olivia, strings.NewReader(file), false, allowed)
	if err != nil {
		t.Fatal(err)
	}
	got := res.Agents
	outcome(t, got[0], "invoice-triage", inventory.ImportCreated)
	outcome(t, got[1], "contract-review", inventory.ImportCreated)
	outcome(t, got[2], "expense-check", inventory.ImportCreated)
	if got[0].Transfer != nil || got[2].Transfer != nil {
		t.Errorf("an agent whose file names no one else offered its ownership: %+v, %+v", got[0].Transfer, got[2].Transfer)
	}
	offered := got[1].Transfer
	if offered == nil || offered.Outcome != inventory.TransferOffered || offered.ID == uuid.Nil {
		t.Fatalf("the ownership of contract-review was not offered: %+v", offered)
	}

	// Each agent is a draft of the importer, as a proposal is, from an import.
	triage, review := f.get(t, got[0].ID), f.get(t, got[1].ID)
	for _, a := range []*inventory.Agent{triage, review, f.get(t, got[2].ID)} {
		if a.Source != "imported" || a.LifecycleState != "draft" || a.PrimaryOwner.ID.String() != f.olivia.ID ||
			a.CreatedBy.ID.String() != f.olivia.ID || len(a.Delegates) != 0 || a.UseCaseID != uc.ID {
			t.Errorf("%s: %+v", a.Slug, a)
		}
	}
	if len(triage.Labels) != 0 || triage.HaltMode != "interrupt" || triage.AIActClassification != "not_assessed" ||
		!maps.Equal(review.Labels, map[string]string{"team": "legal"}) || review.HaltMode != "block" {
		t.Errorf("the members of the file, or the defaults of a proposal: %+v, %+v", triage, review)
	}
	// Nobody owns an agent without accepting it: Otto is offered it.
	if p := review.PendingTransfer; p == nil || p.ID != offered.ID || p.To.ID.String() != f.otto.ID || p.From.ID.String() != f.olivia.ID {
		t.Fatalf("the pending transfer of contract-review: %+v", p)
	}
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.inbox_items
		WHERE kind = 'ownership_transfer' AND principal_id = $1 AND resolved_at IS NULL`, uuid.MustParse(f.otto.ID)); n != 1 {
		t.Errorf("Otto's inbox holds %d offers, want 1", n)
	}
	// Each agent takes a governance state version of its own.
	if f.stateVersion(t, triage.ID) == f.stateVersion(t, review.ID) {
		t.Errorf("two agents share the version %d", f.stateVersion(t, triage.ID))
	}

	// The import is recorded, and so is each change it made, with the
	// request's ID.
	sum := sha256.Sum256([]byte(file))
	recorded := f.events(t, "whitetower.inventory.imported.v1")
	if len(recorded) != 1 || recorded[0].subject != nil || recorded[0].actorID != f.olivia.ID ||
		recorded[0].data["dry_run"] != false || recorded[0].data["agents"] != 3.0 ||
		recorded[0].data["file_sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("the import's event: %+v", recorded)
	}
	if n := len(f.events(t, "whitetower.agent.created.v1")); n != 3 {
		t.Errorf("%d agents created, want 3", n)
	}
	changes := f.events(t, "whitetower.agent.ownership_changed.v1")
	if len(changes) != 1 || changes[0].data["change"] != "transfer_requested" || changes[0].data["principal_id"] != f.otto.ID {
		t.Errorf("the offer's event: %+v", changes)
	}
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.audit_events WHERE request_id = $1`, request.String()); n != 5 {
		t.Errorf("%d events carry the import's request ID, want 5", n)
	}
	// No event and no log of the import holds the owner's email address.
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.audit_events WHERE convert_from(canonical, 'UTF8') LIKE '%example.org%'`); n != 0 {
		t.Errorf("%d events hold an email address", n)
	}
}

// Importing a file again changes nothing that the first import changed: no
// agent, no version, no offer and no event but the import's own.
func TestImportingTheSameFileAgainChangesNothing(t *testing.T) {
	f := setup(t)
	existing := f.propose(t, "invoice-triage")
	f.withEmail(t, f.otto, "otto@example.org")
	f.withEmail(t, f.olivia, "olivia@example.org")
	file := importFile(
		importAgent("invoice-triage", existing.UseCaseID, "ownerEmail: olivia@example.org"),
		importAgent("contract-review", existing.UseCaseID, "ownerEmail: otto@example.org", "labels: {team: legal}"),
	)
	first := f.imported(t, f.olivia, file, false)
	outcome(t, first[0], "invoice-triage", inventory.ImportUnchanged)
	outcome(t, first[1], "contract-review", inventory.ImportCreated)
	head, versions := f.head(t), []int64{f.get(t, first[0].ID).Version, f.get(t, first[1].ID).Version}
	counts := func() []int {
		var n []int
		for _, e := range []string{"whitetower.agent.created.v1", "whitetower.agent.updated.v1", "whitetower.agent.ownership_changed.v1"} {
			n = append(n, len(f.events(t, e)))
		}
		return n
	}
	before := counts()

	again := f.imported(t, f.olivia, file, false)
	outcome(t, again[0], "invoice-triage", inventory.ImportUnchanged)
	outcome(t, again[1], "contract-review", inventory.ImportUnchanged)
	if again[0].Transfer != nil || again[1].Transfer == nil || again[1].Transfer.Outcome != inventory.TransferPending ||
		again[1].Transfer.ID != first[1].Transfer.ID || again[0].ID != first[0].ID || again[1].ID != first[1].ID {
		t.Errorf("the second import: %+v", again)
	}
	if f.head(t) != head || f.get(t, first[0].ID).Version != versions[0] || f.get(t, first[1].ID).Version != versions[1] {
		t.Error("the second import changed a version")
	}
	if after := counts(); !slices.Equal(after, before) {
		t.Errorf("the second import recorded changes: %v, then %v", before, after)
	}
	if n := len(f.events(t, "whitetower.inventory.imported.v1")); n != 2 {
		t.Errorf("%d imports recorded, want 2", n)
	}
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.ownership_transfers`); n != 1 {
		t.Errorf("%d transfers offered, want 1", n)
	}
}

// An agent whose slug exists is edited as Edit edits it: the members that
// the file gives replace the agent's, the others keep their values, and what
// enforcement points see takes a new version.
func TestAnImportEditsAnAgentAsEditDoes(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.propose(t, "invoice-triage")
	block := "block"
	a, err := f.inv.Edit(ctx, f.olivia, a.ID, a.Version, inventory.AgentChanges{HaltMode: &block})
	if err != nil {
		t.Fatal(err)
	}
	agent := strings.NewReplacer("name: Invoice triage", "name: Invoice sorting", "riskTier: high", "riskTier: critical").
		Replace(importAgent("invoice-triage", a.UseCaseID, "labels: {team: legal}", "drillEligible: false"))
	got := f.imported(t, f.olivia, importFile(agent), false)
	outcome(t, got[0], "invoice-triage", inventory.ImportUpdated)
	if !slices.Equal(got[0].Changed, []string{"name", "riskTier", "labels"}) || got[0].ID != a.ID {
		t.Errorf("the update changed %v of %s", got[0].Changed, got[0].ID)
	}
	edited := f.get(t, a.ID)
	if edited.Name != "Invoice sorting" || edited.RiskTier != "critical" || !maps.Equal(edited.Labels, map[string]string{"team": "legal"}) ||
		edited.HaltMode != "block" || edited.Source != "registered" || edited.Version != a.Version+1 {
		t.Errorf("the agent after the import: %+v", edited)
	}
	updated := f.events(t, "whitetower.agent.updated.v1")
	last := updated[len(updated)-1]
	if last.data["state_version"] != float64(f.stateVersion(t, a.ID)) || last.actorID != f.olivia.ID {
		t.Errorf("the edit's event: %+v", last)
	}
}

// Security test ST-91: An import grants nothing that proposeAgent,
// editAgent and requestOwnershipTransfer would not: each agent that one of
// them would refuse is refused, in the same words, and left as it was, while
// the other agents of the file are imported; and an email address that does
// not name exactly one active person with the owner role is refused in the
// same words, whatever the reason.
func TestAnImportRefusesWhatTheAPIRefusesInItsWords(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	uc := f.useCase(t, f.olivia)
	rejected := f.useCase(t, f.olivia)
	f.set(t, `UPDATE whitetower.use_cases SET status = 'rejected' WHERE id = $1`, rejected.ID)
	ottos, err := f.inv.Propose(ctx, f.otto, proposal("ottos-agent", uc.ID))
	if err != nil {
		t.Fatal(err)
	}
	retired := f.propose(t, "retired-agent")
	f.set(t, `UPDATE whitetower.agents SET lifecycle_state = 'retired', retired_at = $2 WHERE id = $1`, retired.ID, epoch)
	proposed := f.propose(t, "proposed-agent")
	f.set(t, `UPDATE whitetower.agents SET lifecycle_state = 'proposed' WHERE id = $1`, proposed.ID)
	kinded := f.propose(t, "kinded-agent")
	pending := f.propose(t, "pending-agent")
	if _, err := f.inv.RequestTransfer(ctx, f.olivia, pending.ID, uuid.MustParse(f.otto.ID)); err != nil {
		t.Fatal(err)
	}
	oscar := f.person(t, "Oscar Owner", "owner")
	f.withEmail(t, oscar, "oscar@example.org")
	twin, other := f.person(t, "Tina Twin", "owner"), f.person(t, "Tom Twin", "owner")
	f.withEmail(t, twin, "twins@example.org")
	f.withEmail(t, other, "twins@example.org")
	gone := f.person(t, "Gus Gone", "owner")
	f.withEmail(t, gone, "gone@example.org")
	f.set(t, `UPDATE whitetower.principals SET status = 'inactive' WHERE id = $1`, uuid.MustParse(gone.ID))
	f.withEmail(t, f.uma, "uma@example.org")
	f.withEmail(t, f.alex, "Oscar@example.org")
	untouched := scalar[int64](t, f, `SELECT sum(version) FROM whitetower.agents`)
	head := f.head(t)

	// What the API's own operations answer to the same requests.
	words := func(err error) string {
		t.Helper()
		var r *inventory.Refusal
		if !errors.As(err, &r) {
			t.Fatalf("got %v, want a refusal", err)
		}
		return r.Detail
	}
	other1 := f.useCase(t, f.olivia)
	renamed := "Invoice sorting"
	_, notOwner := f.inv.Edit(ctx, f.olivia, ottos.ID, ottos.Version, inventory.AgentChanges{Name: &renamed})
	_, noLonger := f.inv.Edit(ctx, f.olivia, retired.ID, retired.Version, inventory.AgentChanges{})
	_, draftOnly := f.inv.Edit(ctx, f.olivia, proposed.ID, proposed.Version, inventory.AgentChanges{UseCaseID: &other1.ID})
	_, wasRejected := f.inv.Propose(ctx, f.olivia, proposal("x", rejected.ID))
	missing := uuid.Must(uuid.NewV7())
	_, noUseCase := f.inv.Propose(ctx, f.olivia, proposal("x", missing))
	gossip := proposal("x", uc.ID)
	gossip.DataCategories = []string{"gossip"}
	_, notCategory := f.inv.Propose(ctx, f.olivia, gossip)
	_, alreadyPending := f.inv.RequestTransfer(ctx, f.olivia, pending.ID, uuid.MustParse(oscar.ID))
	const noOwner = "ownerEmail does not name exactly one active person with the owner role"

	file := importFile(
		importAgent("ottos-agent", uc.ID),
		importAgent("retired-agent", uc.ID),
		importAgent("proposed-agent", other1.ID),
		strings.Replace(importAgent("kinded-agent", uc.ID), "kind: in_house", "kind: third_party", 1),
		importAgent("new-rejected", rejected.ID),
		importAgent("new-missing", missing),
		strings.Replace(importAgent("new-gossip", uc.ID), "[financial_data]", "[gossip]", 1),
		importAgent("pending-agent", uc.ID, "ownerEmail: oscar@example.org"),
		importAgent("new-nobody", uc.ID, "ownerEmail: nobody@example.org"),
		importAgent("new-twins", uc.ID, "ownerEmail: twins@example.org"),
		importAgent("new-gone", uc.ID, "ownerEmail: gone@example.org"),
		importAgent("new-user", uc.ID, "ownerEmail: uma@example.org"),
		importAgent("new-case", uc.ID, "ownerEmail: OSCAR@example.org"),
		importAgent("kinded-agent-twin", uc.ID),
	)
	got := f.imported(t, f.olivia, file, false)
	for i, want := range []string{
		words(notOwner), words(noLonger), words(draftOnly), "an agent's kind never changes", words(wasRejected),
		words(noUseCase), words(notCategory), words(alreadyPending), noOwner, noOwner, noOwner, noOwner, noOwner,
	} {
		t.Run(got[i].Slug, func(t *testing.T) {
			outcome(t, got[i], got[i].Slug, inventory.ImportRefused)
			if got[i].Refusal.Detail != want {
				t.Errorf("refused with %q, want %q", got[i].Refusal.Detail, want)
			}
		})
	}
	outcome(t, got[13], "kinded-agent-twin", inventory.ImportCreated)
	if kinded := f.get(t, kinded.ID); kinded.Kind != "in_house" {
		t.Errorf("the kind changed: %+v", kinded)
	}
	// Nothing of a refused agent changed: one agent and its version were
	// added, no other.
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.agents WHERE slug LIKE 'new-%'`); n != 0 {
		t.Errorf("%d refused agents were created", n)
	}
	if v := scalar[int64](t, f, `SELECT sum(version) FROM whitetower.agents WHERE slug <> 'kinded-agent-twin'`); v != untouched {
		t.Errorf("a refused agent changed: the versions sum to %d, then %d", untouched, v)
	}
	if f.head(t) != head+1 {
		t.Errorf("the import took %d versions, want 1", f.head(t)-head)
	}
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.ownership_transfers`); n != 1 {
		t.Errorf("%d transfers, want the one offered before the import", n)
	}
}

// Security test ST-91: An import offers an agent's ownership only as its
// primary owner would, with the refusals of requestOwnershipTransfer: an
// operator who also holds the owner role edits any agent, as editAgent lets
// them, but offers no agent that is not theirs.
func TestAnImportOffersOnlyAsThePrimaryOwnerWould(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.propose(t, "invoice-triage")
	orla := f.member(t, "Orla Operator", "owner", "operator")
	f.withEmail(t, f.otto, "otto@example.org")
	_, err := f.inv.RequestTransfer(ctx, orla, a.ID, uuid.MustParse(f.otto.ID))
	var api *inventory.Refusal
	if !errors.As(err, &api) {
		t.Fatalf("the API let an operator offer an agent that is not theirs: %v", err)
	}
	got := f.imported(t, orla, importFile(importAgent("invoice-triage", a.UseCaseID, "ownerEmail: otto@example.org")), false)
	outcome(t, got[0], "invoice-triage", inventory.ImportRefused)
	if got[0].Refusal.Detail != api.Detail || got[0].Refusal.Kind != api.Kind {
		t.Errorf("refused with %+v, the API with %+v", got[0].Refusal, api)
	}
	if p := f.get(t, a.ID).PendingTransfer; p != nil {
		t.Errorf("the agent was offered: %+v", p)
	}
	// Without the offer, the operator edits it, as editAgent lets them.
	edit := strings.Replace(importAgent("invoice-triage", a.UseCaseID), "name: Invoice triage", "name: Invoice sorting", 1)
	got = f.imported(t, orla, importFile(edit), false)
	outcome(t, got[0], "invoice-triage", inventory.ImportUpdated)
}

// A dry run writes nothing, records itself, and says what the import would
// do, without naming whom an email address names; the import then does it.
func TestADryRunWritesNothingAndSaysWhatTheImportWouldDo(t *testing.T) {
	f := setup(t)
	a := f.propose(t, "invoice-triage")
	pending := f.propose(t, "pending-agent")
	if _, err := f.inv.RequestTransfer(context.Background(), f.olivia, pending.ID, uuid.MustParse(f.otto.ID)); err != nil {
		t.Fatal(err)
	}
	f.withEmail(t, f.otto, "otto@example.org")
	file := importFile(
		strings.Replace(importAgent("invoice-triage", a.UseCaseID), "name: Invoice triage", "name: Invoice sorting", 1),
		importAgent("contract-review", a.UseCaseID, "ownerEmail: otto@example.org"),
		importAgent("pending-agent", pending.UseCaseID, "ownerEmail: otto@example.org"),
	)
	head := f.head(t)
	agents := scalar[int](t, f, `SELECT count(*) FROM whitetower.agents`)
	items := scalar[int](t, f, `SELECT count(*) FROM whitetower.inbox_items`)
	dry := f.imported(t, f.olivia, file, true)
	outcome(t, dry[0], "invoice-triage", inventory.ImportUpdated)
	outcome(t, dry[1], "contract-review", inventory.ImportCreated)
	outcome(t, dry[2], "pending-agent", inventory.ImportUnchanged)
	if !slices.Equal(dry[0].Changed, []string{"name"}) || dry[0].ID != a.ID || dry[1].ID != uuid.Nil || dry[2].ID != pending.ID {
		t.Errorf("the dry run: %+v", dry)
	}
	if tr := dry[1].Transfer; tr == nil || tr.Outcome != inventory.TransferOffered || tr.ID != uuid.Nil {
		t.Errorf("a dry run's offer: %+v", tr)
	}
	if tr := dry[2].Transfer; tr == nil || tr.Outcome != inventory.TransferPending || tr.ID != uuid.Nil {
		t.Errorf("a dry run's pending transfer: %+v", tr)
	}
	if f.head(t) != head || scalar[int](t, f, `SELECT count(*) FROM whitetower.agents`) != agents ||
		scalar[int](t, f, `SELECT count(*) FROM whitetower.inbox_items`) != items || f.get(t, a.ID).Version != a.Version {
		t.Error("the dry run wrote")
	}
	recorded := f.events(t, "whitetower.inventory.imported.v1")
	if len(recorded) != 1 || recorded[0].data["dry_run"] != true {
		t.Fatalf("the dry run's event: %+v", recorded)
	}

	real := f.imported(t, f.olivia, file, false)
	for i := range real {
		if real[i].Outcome != dry[i].Outcome || !slices.Equal(real[i].Changed, dry[i].Changed) ||
			(real[i].Transfer == nil) != (dry[i].Transfer == nil) || real[i].Transfer != nil && real[i].Transfer.Outcome != dry[i].Transfer.Outcome {
			t.Errorf("the dry run said %+v, the import did %+v", dry[i], real[i])
		}
	}
}

// Security test ST-91: Only a person with the owner role, with agent.propose
// within their token's scopes, imports, as only they propose: everyone else
// is refused before the file is read, and nothing is recorded.
func TestOnlyAPersonWithTheOwnerRoleImports(t *testing.T) {
	f := setup(t)
	scoped := f.olivia
	scoped.Scopes = []string{"inventory.view", "agent.metadata.edit"}
	machine := auth.Principal{ID: uuid.Must(uuid.NewV7()).String(), Kind: auth.ServiceAccount, Roles: []string{"owner"}}
	breakglass := auth.Principal{ID: f.omar.ID, Kind: auth.Human, Roles: []string{"operator", "owner"}, IsBreakglass: true}
	for _, c := range []struct {
		name   string
		caller auth.Principal
		detail string
	}{
		{"a service account", machine, "only a person can propose an agent, and own it"},
		{"a user", f.uma, "your roles do not permit this"},
		{"an operator", f.omar, "your roles do not permit this"},
		{"the advisory committee", f.alex, "your roles do not permit this"},
		{"a token without the scope", scoped, "your roles do not permit this"},
		{"a break-glass session", breakglass, "your roles do not permit this"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := f.inv.Import(context.Background(), c.caller, unread{t}, false, allowed)
			var r *inventory.Refusal
			if !errors.As(err, &r) || r.Kind != inventory.Forbidden || r.Detail != c.detail {
				t.Fatalf("got %v, want %q", err, c.detail)
			}
		})
	}
	if n := len(f.events(t, "whitetower.inventory.imported.v1")); n != 0 {
		t.Errorf("%d refused imports recorded", n)
	}
}

// unread is a file that fails its test when it is read.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("the file of a refused caller was read")
	return 0, io.EOF
}

// One import runs at a time in the deployment: while another holds the
// imports' lock, an import is refused and records nothing, while a dry run,
// which writes nothing, runs, and a file that the reader refuses is refused
// as such, having taken no lock. Once the lock is free, the import runs.
func TestOneImportRunsAtATime(t *testing.T) {
	f := setup(t)
	uc := f.useCase(t, f.olivia)
	file := importFile(importAgent("invoice-triage", uc.ID))
	proceed, done := f.held(t,
		func(ctx context.Context, tx *db.Tx) error {
			_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, inventory.ImportLock)
			return err
		},
		func(context.Context, *db.Tx) error { return nil })
	_, err := imports(f.inv, f.olivia, file, false)
	var r *inventory.Refusal
	if !errors.As(err, &r) || r.Kind != inventory.Busy || r.Detail != "another import runs, or too many do: retry in a moment" {
		t.Fatalf("got %v, want a Busy refusal", err)
	}
	if _, err := imports(f.inv, f.olivia, "version: 2\n", false); !errors.As(err, &r) || r.Kind != inventory.Invalid {
		t.Fatalf("a malformed file: %v, want an Invalid refusal", err)
	}
	if n := len(f.events(t, "whitetower.inventory.imported.v1")); n != 0 {
		t.Fatalf("%d refused imports recorded", n)
	}
	dry := f.imported(t, f.olivia, file, true)
	outcome(t, dry[0], "invoice-triage", inventory.ImportCreated)
	proceed()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got := f.imported(t, f.olivia, file, false)
	outcome(t, got[0], "invoice-triage", inventory.ImportCreated)
}

// A caller runs one import or dry run at a time on a replica, and the
// replica two: the gate of imports refuses another.
func TestTheGateOfImportsLetsInOnePerCaller(t *testing.T) {
	f := setup(t)
	leave, err := inventory.OccupyImports(f.inv, f.olivia.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer leave()
	_, err = f.inv.Import(context.Background(), f.olivia, unread{t}, true, allowed)
	refused(t, err, inventory.Busy)
}

// failingVersions fails the transaction that takes the version given, as a
// database that goes away would.
type failingVersions struct {
	inventory.StateVersions
	mu            sync.Mutex
	calls, failAt int
}

func (v *failingVersions) Next(ctx context.Context, tx *db.Tx) (int64, error) {
	v.mu.Lock()
	v.calls++
	n := v.calls
	v.mu.Unlock()
	if n == v.failAt {
		return 0, errors.New("the database went away")
	}
	return v.StateVersions.Next(ctx, tx)
}

// An import that fails midway stops: the agents it imported stay, the one
// it was importing is left as it was, and the others are not touched. It
// lets go of the imports' lock, and the same file imported again finishes
// it.
func TestAnImportThatFailsMidwayIsFinishedByTheSameFile(t *testing.T) {
	f := setup(t)
	uc := f.useCase(t, f.olivia)
	opts := f.opts
	opts.Versions = &failingVersions{StateVersions: f.opts.Versions, failAt: 2}
	failing := inventory.New(opts)
	file := importFile(importAgent("first", uc.ID), importAgent("second", uc.ID), importAgent("third", uc.ID))
	_, err := imports(failing, f.olivia, file, false)
	var r *inventory.Refusal
	if err == nil || errors.As(err, &r) {
		t.Fatalf("got %v, want the failure", err)
	}
	if f.agentBySlug(t, "first") == nil || f.agentBySlug(t, "second") != nil || f.agentBySlug(t, "third") != nil {
		t.Fatal("the import did not stop at the agent that failed")
	}
	got := f.imported(t, f.olivia, file, false)
	outcome(t, got[0], "first", inventory.ImportUnchanged)
	outcome(t, got[1], "second", inventory.ImportCreated)
	outcome(t, got[2], "third", inventory.ImportCreated)
}

// An import that runs out of its time stops, is refused as such, and lets go
// of the imports' lock.
func TestAnImportThatRunsOutOfTimeStops(t *testing.T) {
	f := setup(t)
	uc := f.useCase(t, f.olivia)
	hurried := inventory.New(f.opts)
	inventory.ShortenImports(hurried, time.Nanosecond)
	file := importFile(importAgent("invoice-triage", uc.ID))
	_, err := imports(hurried, f.olivia, file, false)
	var r *inventory.Refusal
	if !errors.As(err, &r) || r.Kind != inventory.TimedOut || r.Detail != "the import ran out of time: import the same file again to finish it" {
		t.Fatalf("got %v, want a TimedOut refusal", err)
	}
	got := f.imported(t, f.olivia, file, false)
	outcome(t, got[0], "invoice-triage", inventory.ImportCreated)
}

// tickingVersions moves the clock a second on as each transaction takes its
// version, as importing an agent takes time.
type tickingVersions struct {
	inventory.StateVersions
	advance func()
}

func (v *tickingVersions) Next(ctx context.Context, tx *db.Tx) (int64, error) {
	v.advance()
	return v.StateVersions.Next(ctx, tx)
}

// An import authenticates its request again before its first agent, then at
// most once a second, on the inventory's clock, and stops as soon as the
// request no longer authenticates: the agents it imported stay.
func TestAnImportStopsOnceItsRequestNoLongerAuthenticates(t *testing.T) {
	f := setup(t)
	uc := f.useCase(t, f.olivia)
	file := importFile(importAgent("a1", uc.ID), importAgent("a2", uc.ID), importAgent("a3", uc.ID), importAgent("a4", uc.ID))

	// While the clock stands still, the request is checked once.
	checks := 0
	count := func(context.Context) error { checks++; return nil }
	if _, err := f.inv.Import(context.Background(), f.olivia, strings.NewReader(file), true, count); err != nil || checks != 1 {
		t.Fatalf("%d checks, %v; want 1", checks, err)
	}

	opts := f.opts
	opts.Versions = &tickingVersions{StateVersions: f.opts.Versions, advance: func() { f.clk.Advance(time.Second) }}
	ticking := inventory.New(opts)
	revoked := errors.New("the session was revoked")
	checks = 0
	revokedAtThird := func(context.Context) error {
		checks++
		if checks == 3 {
			return revoked
		}
		return nil
	}
	_, err := ticking.Import(context.Background(), f.olivia, strings.NewReader(file), false, revokedAtThird)
	if !errors.Is(err, revoked) || checks != 3 {
		t.Fatalf("%d checks, %v; want the third to stop the import", checks, err)
	}
	for slug, want := range map[string]bool{"a1": true, "a2": true, "a3": false, "a4": false} {
		if (f.agentBySlug(t, slug) != nil) != want {
			t.Errorf("%s imported: %v, want %v", slug, !want, want)
		}
	}
}

// Security test ST-91: An import refuses its refused agents before it takes
// any lock: while another session holds the agents' rows and the selector
// halts' lock, as a selector halt does, every refused agent gets its refusal
// at once, never a lock timeout, and an edit of what selector halts do not
// match takes no selector lock. An agent that the import creates, or whose
// labels it changes, waits for the selector halt.
func TestAnImportRefusesBeforeItTakesALock(t *testing.T) {
	f := setup(t)
	inv := f.impatient(t)
	uc := f.useCase(t, f.olivia)
	ottos, err := f.inv.Propose(context.Background(), f.otto, proposal("ottos-agent", uc.ID))
	if err != nil {
		t.Fatal(err)
	}
	mine := f.propose(t, "invoice-triage")
	rejected := f.useCase(t, f.olivia)
	f.set(t, `UPDATE whitetower.use_cases SET status = 'rejected' WHERE id = $1`, rejected.ID)
	f.held(t,
		func(ctx context.Context, tx *db.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, govstate.SelectorHaltsLock); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `SELECT 1 FROM whitetower.agents WHERE id = ANY($1) FOR NO KEY UPDATE`, []uuid.UUID{ottos.ID})
			return err
		},
		func(context.Context, *db.Tx) error { return nil })
	refusedOnly := importFile(
		strings.Replace(importAgent("ottos-agent", uc.ID, "labels: {team: hr}"), "riskTier: high", "riskTier: critical", 1),
		importAgent("new-rejected", rejected.ID),
		importAgent("new-nobody", uc.ID, "ownerEmail: nobody@example.org"),
	)
	res, err := imports(inv, f.olivia, refusedOnly, false)
	if err != nil {
		t.Fatalf("an import of refused agents waited: %v", err)
	}
	for _, o := range res.Agents {
		outcome(t, o, o.Slug, inventory.ImportRefused)
	}
	renamed := strings.Replace(importAgent("invoice-triage", mine.UseCaseID), "name: Invoice triage", "name: Invoice sorting", 1)
	res, err = imports(inv, f.olivia, importFile(renamed), false)
	if err != nil {
		t.Fatalf("an edit of the name waited for the selector halts' lock: %v", err)
	}
	outcome(t, res.Agents[0], "invoice-triage", inventory.ImportUpdated)
	_, err = imports(inv, f.olivia, importFile(importAgent("contract-review", uc.ID)), false)
	waited(t, err)
	_, err = imports(inv, f.olivia, importFile(importAgent("invoice-triage", mine.UseCaseID, "labels: {team: hr}")), false)
	waited(t, err)
}

// An offer of an agent's ownership writes its recipient's inbox in a
// transaction of its own, after the agent's, and never while a transaction
// holds the version counter.
func TestAnImportWritesNoInboxUnderTheVersionCounter(t *testing.T) {
	f := setup(t)
	uc := f.useCase(t, f.olivia)
	f.withEmail(t, f.otto, "otto@example.org")
	inv, versions := f.counting(`SELECT count(*) FROM whitetower.inbox_items WHERE kind = 'ownership_transfer'`)
	file := importFile(
		importAgent("invoice-triage", uc.ID, "ownerEmail: otto@example.org"),
		importAgent("contract-review", uc.ID, "ownerEmail: otto@example.org"),
	)
	if _, err := imports(inv, f.olivia, file, false); err != nil {
		t.Fatal(err)
	}
	// Each agent's transaction took its version seeing only the offers of
	// the agents before it, which committed.
	if seen := versions.seen(); !slices.Equal(seen, []int{0, 1}) {
		t.Errorf("the transactions that took a version saw %v offers, want [0 1]", seen)
	}
}
