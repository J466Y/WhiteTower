package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// inbox returns every open item in the caller's inbox, newest first.
func (f *fixture) inbox(t *testing.T, caller auth.Principal) []inventory.InboxItem {
	t.Helper()
	items, more, err := f.inv.Inbox(context.Background(), caller, nil, 200)
	if err != nil {
		t.Fatal(err)
	}
	if more {
		t.Fatal("the inbox holds more than one page")
	}
	return items
}

// holds reports whether the items hold one of the kind given about the
// subject given.
func holds(items []inventory.InboxItem, kind string, subject uuid.UUID) bool {
	return slices.ContainsFunc(items, func(i inventory.InboxItem) bool { return i.Kind == kind && i.SubjectID == subject })
}

// addItem puts an item in the inbox as a later plan's writer would, at the
// time given, and returns its ID: addressed to the principal that to names,
// or else to the role it names, about the subject and the agent given.
func (f *fixture) addItem(t *testing.T, to, kind, subjectType string, subject uuid.UUID, agent *uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	var principal, role *string
	if _, err := uuid.Parse(to); err == nil {
		principal = &to
	} else {
		role = &to
	}
	f.set(t, `INSERT INTO whitetower.inbox_items (id, principal_id, role, kind, subject_type, subject_id, agent_id, created_at)
		VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8)`, id, principal, role, kind, subjectType, subject, agent, at)
	return id
}

// toolingRequest records a pending request of the person given to enable a
// model for the agent, with its item in the advisory committee's inbox, as
// plan P1-16 does, and returns the request's ID.
func (f *fixture) toolingRequest(t *testing.T, agent uuid.UUID, by auth.Principal) uuid.UUID {
	t.Helper()
	model, request := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	f.set(t, `INSERT INTO whitetower.catalog_models (id, key, provider, endpoint, name, first_agent_id, first_seen_at, last_seen_at)
		VALUES ($1, 'openai/' || $2, 'openai', 'https://api.openai.com', $2, $3, $4, $4)`, model, model.String(), agent, f.clk.Now())
	f.set(t, `INSERT INTO whitetower.tooling_requests (id, agent_id, model_id, reason, requested_by, requested_at, status)
		VALUES ($1, $2, $3, 'Triage needs it.', $4, $5, 'pending')`, request, agent, model, uuid.MustParse(by.ID), f.clk.Now())
	f.addItem(t, "advisory", "tooling_request", "tooling_request", request, &agent, f.clk.Now())
	return request
}

// Each pending item appears in the inbox of the principal or the role it is
// addressed to, and in no other, and leaves it once someone handles it (plan
// P1-04, step 10): a proposal waiting for validation, an ownership transfer,
// a review's sign-off, a review due, and the catalog's entries and requests
// to enable tooling waiting for review.
func TestEachPendingItemIsInTheRightInboxesUntilHandled(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	proposed := f.submitted(t, "proposed")
	offered := f.propose(t, "offered")
	transfer, err := f.inv.RequestTransfer(ctx, f.olivia, offered.ID, uuid.MustParse(f.otto.ID))
	if err != nil {
		t.Fatal(err)
	}
	signed, review := f.completed(t, "signed")
	reminded := f.inState(t, "reminded", "active")
	due := f.openReview(t, reminded.ID)
	f.clk.Advance(due.DueAt.Add(-30 * day).Sub(f.clk.Now()))
	if err := f.runGuard(t); err != nil {
		t.Fatal(err)
	}
	entry := uuid.Must(uuid.NewV7())
	f.addItem(t, "advisory", "catalog_review", "catalog_server", entry, nil, f.clk.Now())
	request := f.toolingRequest(t, reminded.ID, f.olivia)

	type held struct {
		kind    string
		subject uuid.UUID
		agent   uuid.UUID
		role    string
	}
	want := map[string][]held{
		"olivia": {{"review_due", due.ID, reminded.ID, ""}},
		"otto":   {{"ownership_transfer", transfer.ID, offered.ID, ""}},
		"alex": {
			{"use_case_validation", proposed.ID, proposed.ID, "advisory"},
			{"review_signoff", review.ID, signed.ID, "advisory"},
			{"catalog_review", entry, uuid.Nil, "advisory"},
			{"tooling_request", request, reminded.ID, "advisory"},
		},
		"omar": nil,
		"uma":  nil,
	}
	people := map[string]auth.Principal{"olivia": f.olivia, "otto": f.otto, "alex": f.alex, "omar": f.omar, "uma": f.uma}
	for name, p := range people {
		var got []held
		for _, i := range f.inbox(t, p) {
			if i.Dismissible {
				continue // a notice, such as the owner's of a validation
			}
			h := held{kind: i.Kind, subject: i.SubjectID, role: i.Role}
			if i.AgentID != nil {
				h.agent = *i.AgentID
			}
			got = append(got, h)
		}
		for _, w := range want[name] {
			if !slices.Contains(got, w) {
				t.Errorf("%s's inbox lacks %+v: %+v", name, w, got)
			}
		}
		if len(got) != len(want[name]) {
			t.Errorf("%s's inbox holds %+v, want %+v", name, got, want[name])
		}
	}

	// Each item leaves the inbox once someone handles it.
	if _, err := f.act(f.alex, proposed, "validate", "Fine."); err != nil {
		t.Fatal(err)
	}
	if _, err := f.inv.DeclineTransfer(ctx, f.otto, offered.ID, transfer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.inv.SignOffReview(ctx, f.alex, review.ID, review.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := f.inv.CompleteReview(ctx, f.olivia, due.ID, due.Version, attested()); err != nil {
		t.Fatal(err)
	}
	f.set(t, `UPDATE whitetower.inbox_items SET resolved_at = $1 WHERE subject_id = ANY($2)`, f.clk.Now(), []uuid.UUID{entry, request})
	for name, p := range people {
		items := f.inbox(t, p)
		for _, w := range want[name] {
			if holds(items, w.kind, w.subject) {
				t.Errorf("%s's inbox still holds the %s item about %s", name, w.kind, w.subject)
			}
		}
	}
}

// Security test ST-90: an inbox lists no item its reader may not see: an
// agent hidden from them, a subject outside their permissions or their
// token's scopes, a kind of subject that no rule knows, or a decision that
// separation of duties keeps from them. Items addressed to a role reach the
// people who hold it now, as the Authorizer reads their roles, and never a
// service account or a break-glass session.
func TestAnInboxShowsNoItemItsReaderMayNotSee(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	otto := uuid.MustParse(f.otto.ID)
	draft := f.propose(t, "draft")
	active := f.inState(t, "active", "active")
	hidden, err := f.inv.RequestTransfer(ctx, f.olivia, draft.ID, otto)
	if err != nil {
		t.Fatal(err)
	}
	shown, err := f.inv.RequestTransfer(ctx, f.olivia, active.ID, otto)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("an agent hidden from them", func(t *testing.T) {
		// Otto keeps only the user role: he sees the active agent's transfer
		// alone, as he sees that agent alone.
		user := f.otto
		user.Roles = []string{"user"}
		items := f.inbox(t, user)
		if len(items) != 1 || !holds(items, "ownership_transfer", shown.ID) {
			t.Errorf("a user's inbox holds %+v, want the active agent's transfer alone", items)
		}
		if items := f.inbox(t, f.otto); !holds(items, "ownership_transfer", hidden.ID) || !holds(items, "ownership_transfer", shown.ID) {
			t.Errorf("an owner's inbox holds %+v, want both transfers", items)
		}
		if items := f.inbox(t, f.olivia); holds(items, "ownership_transfer", shown.ID) {
			t.Error("the transfers that Otto was offered are in Olivia's inbox")
		}
	})

	proposed := f.submitted(t, "proposed")
	entry := uuid.Must(uuid.NewV7())
	f.addItem(t, "advisory", "catalog_review", "catalog_tool", entry, nil, f.clk.Now())
	request := f.toolingRequest(t, active.ID, f.olivia)
	sam := f.member(t, "Sam Steering", "steering")
	event := uuid.Must(uuid.NewV7())
	f.addItem(t, "steering", "role_granted", "audit_event", event, nil, f.clk.Now())

	t.Run("a subject outside their permissions or their token's scopes", func(t *testing.T) {
		for _, tt := range []struct {
			scopes                     []string
			proposal, catalog, tooling bool
		}{
			{scopes: []string{"identity.me.read"}},
			{scopes: []string{"identity.me.read", "inventory.view"}, proposal: true},
			{scopes: []string{"identity.me.read", "catalog.view"}, catalog: true},
			{scopes: []string{"identity.me.read", "inventory.view", "catalog.view"}, proposal: true, catalog: true, tooling: true},
			{scopes: []string{"*"}, proposal: true, catalog: true, tooling: true},
		} {
			token := f.alex
			token.Scopes = tt.scopes
			items := f.inbox(t, token)
			if holds(items, "use_case_validation", proposed.ID) != tt.proposal || holds(items, "catalog_review", entry) != tt.catalog ||
				holds(items, "tooling_request", request) != tt.tooling {
				t.Errorf("a token with the scopes %v lists %+v", tt.scopes, items)
			}
		}
		token := f.alex
		token.Scopes = []string{"inventory.view", "catalog.view"}
		_, _, err := f.inv.Inbox(ctx, token, nil, 50)
		refused(t, err, inventory.Forbidden)

		if items := f.inbox(t, sam); len(items) != 1 || !holds(items, "role_granted", event) {
			t.Errorf("the steering committee's inbox holds %+v, want the grant alone", items)
		}
		token = sam
		token.Scopes = []string{"identity.me.read", "inventory.view"}
		if items := f.inbox(t, token); len(items) != 0 {
			t.Errorf("a token without audit.events.read lists %+v", items)
		}
	})

	t.Run("a decision that separation of duties keeps from them", func(t *testing.T) {
		// Dee is on the advisory committee and has the owner role: a
		// delegate, a former delegate or the creator of an agent's use case
		// sees nothing that asks them to decide on the agent.
		dee := f.member(t, "Dee Delegate", "advisory", "owner")
		if _, err := f.inv.AddDelegate(ctx, f.olivia, proposed.ID, uuid.MustParse(dee.ID)); err != nil {
			t.Fatal(err)
		}
		if items := f.inbox(t, dee); holds(items, "use_case_validation", proposed.ID) {
			t.Error("a delegate is asked to validate the proposal")
		}
		if err := f.inv.RemoveDelegate(ctx, f.olivia, proposed.ID, uuid.MustParse(dee.ID), "Moved teams."); err != nil {
			t.Fatal(err)
		}
		if items := f.inbox(t, dee); holds(items, "use_case_validation", proposed.ID) {
			t.Error("a former delegate is asked to validate the proposal")
		}
		cora := f.member(t, "Cora Creator", "advisory", "owner")
		theirs, err := f.inv.Propose(ctx, f.olivia, proposal("theirs", f.useCase(t, cora).ID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.act(f.olivia, theirs, "submit", ""); err != nil {
			t.Fatal(err)
		}
		if items := f.inbox(t, cora); holds(items, "use_case_validation", theirs.ID) || !holds(items, "use_case_validation", proposed.ID) {
			t.Errorf("the use case's creator lists %+v, want the other proposal only", items)
		}
		if items := f.inbox(t, f.alex); !holds(items, "use_case_validation", theirs.ID) || !holds(items, "use_case_validation", proposed.ID) {
			t.Errorf("an advisory member without a part lists %+v, want both proposals", items)
		}

		// A review's sign-off: neither a delegate nor whoever completed the
		// review is asked to sign it off.
		signed, review := f.completed(t, "signed")
		if _, err := f.inv.AddDelegate(ctx, f.olivia, signed.ID, uuid.MustParse(dee.ID)); err != nil {
			t.Fatal(err)
		}
		if items := f.inbox(t, dee); holds(items, "review_signoff", review.ID) {
			t.Error("a delegate is asked to sign off the review")
		}
		if items := f.inbox(t, f.alex); !holds(items, "review_signoff", review.ID) {
			t.Error("an advisory member without a part is not asked to sign off the review")
		}
		f.set(t, `UPDATE whitetower.reviews SET completed_by = $1 WHERE id = $2`, uuid.MustParse(f.alex.ID), review.ID)
		if items := f.inbox(t, f.alex); holds(items, "review_signoff", review.ID) {
			t.Error("whoever completed the review is asked to sign it off")
		}

		// A request to enable tooling: neither its requester nor a party.
		asked := f.toolingRequest(t, active.ID, f.alex)
		ada := f.member(t, "Ada Advisory", "advisory")
		if items := f.inbox(t, f.alex); holds(items, "tooling_request", asked) || !holds(items, "tooling_request", request) {
			t.Errorf("the requester lists %+v, want the other request only", items)
		}
		if items := f.inbox(t, ada); !holds(items, "tooling_request", asked) || !holds(items, "tooling_request", request) {
			t.Errorf("an advisory member without a part lists %+v, want both requests", items)
		}
		if _, err := f.inv.AddDelegate(ctx, f.olivia, active.ID, uuid.MustParse(dee.ID)); err != nil {
			t.Fatal(err)
		}
		if items := f.inbox(t, dee); holds(items, "tooling_request", asked) || holds(items, "tooling_request", request) {
			t.Error("a delegate is asked to approve a request to enable tooling for the agent")
		}
	})

	t.Run("roles as the reader holds them now, and people only", func(t *testing.T) {
		// Alex's session lost the advisory role, which his groups still map
		// to: his inbox no longer holds the committee's items.
		former := f.alex
		former.Roles = []string{"user"}
		if items := f.inbox(t, former); len(items) != 0 {
			t.Errorf("a former advisory member lists %+v", items)
		}
		bot := f.serviceAccount(t, "advisory")
		if items := f.inbox(t, bot); len(items) != 0 {
			t.Errorf("a service account with the advisory role lists %+v", items)
		}
		f.addItem(t, "operator", "agent_suspended", "agent", active.ID, &active.ID, f.clk.Now())
		if items := f.inbox(t, f.omar); !holds(items, "agent_suspended", active.ID) {
			t.Errorf("an operator lists %+v, want the suspension", items)
		}
		custodian := auth.Principal{
			ID: f.omar.ID, Kind: auth.Human, Roles: []string{"operator"}, IsBreakglass: true,
			Scopes: []string{"halt.agent.issue", "halt.fleet.issue", "inventory.view", "audit.events.read", "identity.me.read"},
		}
		if items := f.inbox(t, custodian); len(items) != 0 {
			t.Errorf("a break-glass session with the operator role lists %+v", items)
		}
	})

	t.Run("a kind of subject that no rule knows", func(t *testing.T) {
		module := uuid.Must(uuid.NewV7())
		f.addItem(t, "operator", "module_approval", "module", module, nil, f.clk.Now())
		if items := f.inbox(t, f.omar); holds(items, "module_approval", module) {
			t.Error("an item about a kind of subject that no rule knows is listed")
		}
	})
}

// The inbox lists its items newest first, and those created at the same time
// by ID, a page at a time.
func TestTheInboxListsTheNewestFirstOnePageAtATime(t *testing.T) {
	f := setup(t)
	a := f.inState(t, "invoice-triage", "active")
	type created struct {
		at time.Time
		id uuid.UUID
	}
	var items []created
	for _, at := range []time.Duration{0, time.Minute, time.Minute, 2 * time.Minute, 3 * time.Minute} {
		items = append(items, created{epoch.Add(at), f.addItem(t, "operator", "agent_suspended", "agent", a.ID, &a.ID, epoch.Add(at))})
	}
	slices.SortFunc(items, func(x, y created) int {
		if c := y.at.Compare(x.at); c != 0 {
			return c
		}
		return strings.Compare(y.id.String(), x.id.String())
	})
	var want []uuid.UUID
	for _, i := range items {
		want = append(want, i.id)
	}
	var got []uuid.UUID
	var after *inventory.InboxPosition
	for page := 0; page < 3; page++ {
		items, more, err := f.inv.Inbox(context.Background(), f.omar, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range items {
			got = append(got, i.ID)
		}
		if more != (page < 2) {
			t.Fatalf("page %d: more is %t", page, more)
		}
		last := items[len(items)-1]
		after = &inventory.InboxPosition{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A read of the inbox that runs longer than the inventory lets a statement
// run is refused as having run out of time.
func TestAnInboxReadThatRunsOutOfTimeIsRefused(t *testing.T) {
	f := setup(t)
	held, release, holder := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		holder <- f.pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
			if _, err := tx.Exec(ctx, `LOCK TABLE whitetower.inbox_items IN ACCESS EXCLUSIVE MODE`); err != nil {
				return err
			}
			close(held)
			<-release
			return nil
		})
	}()
	t.Cleanup(func() {
		close(release)
		if err := <-holder; err != nil {
			t.Error(err)
		}
	})
	<-held
	start := time.Now()
	_, _, err := f.inv.Inbox(context.Background(), f.alex, nil, 50)
	refused(t, err, inventory.TimedOut)
	if took := time.Since(start); took < time.Second || took > 10*time.Second {
		t.Errorf("the read ran for %s, want about the statement timeout of 1s", took)
	}
}

// countedAtNext counts, each time a transaction takes its version, what a
// query reads in that transaction: a test sees from it what a writer wrote
// before it took the version counter.
type countedAtNext struct {
	inventory.StateVersions
	query  string
	mu     sync.Mutex
	counts []int
}

func (v *countedAtNext) Next(ctx context.Context, tx *db.Tx) (int64, error) {
	var n int
	if err := tx.QueryRow(ctx, v.query).Scan(&n); err != nil {
		return 0, err
	}
	v.mu.Lock()
	v.counts = append(v.counts, n)
	v.mu.Unlock()
	return v.StateVersions.Next(ctx, tx)
}

// seen returns what the query read, once for each version taken.
func (v *countedAtNext) seen() []int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.counts)
}

// counting returns an inventory whose transactions count, as they take their
// version, what the query reads.
func (f *fixture) counting(query string) (*inventory.Inventory, *countedAtNext) {
	versions := &countedAtNext{StateVersions: f.opts.Versions, query: query}
	opts := f.opts
	opts.Versions = versions
	return inventory.New(opts), versions
}

// notices counts the notices about agents in the inbox.
const notices = `SELECT count(*) FROM whitetower.inbox_items
	WHERE kind IN ('agent_changes_requested', 'agent_rejected', 'agent_validated', 'agent_suspended')`

// The advisory committee's decision on a proposal tells the agent's primary
// owner, with a notice in their inbox alone, which they may dismiss (T4 to
// T6). Each decision writes its notice before it takes its version.
func TestADecisionOnAProposalTellsItsPrimaryOwner(t *testing.T) {
	f := setup(t)
	inv, versions := f.counting(notices)
	decisions := []struct {
		agent          *inventory.Agent
		action, notice string
	}{
		{f.submitted(t, "changes"), "request_changes", "agent_changes_requested"},
		{f.submitted(t, "rejected"), "reject", "agent_rejected"},
		{f.submitted(t, "validated"), "validate", "agent_validated"},
	}
	for _, d := range decisions {
		if _, err := inv.Transition(context.Background(), f.alex, d.agent.ID, d.agent.Version, d.action, "Decided."); err != nil {
			t.Fatal(err)
		}
	}
	if got := versions.seen(); !slices.Equal(got, []int{1, 2, 3}) {
		t.Errorf("the decisions saw %v notices as they took their versions, want 1, 2 and 3", got)
	}
	items := f.inbox(t, f.olivia)
	for _, d := range decisions {
		i := slices.IndexFunc(items, func(i inventory.InboxItem) bool { return i.Kind == d.notice })
		if i < 0 || items[i].SubjectType != "agent" || items[i].SubjectID != d.agent.ID || items[i].AgentID == nil ||
			*items[i].AgentID != d.agent.ID || items[i].Role != "" || !items[i].Dismissible || !items[i].CreatedAt.Equal(epoch) {
			t.Errorf("the primary owner's inbox holds %+v, want the notice %s about %s", items, d.notice, d.agent.ID)
		}
	}
	for _, p := range []auth.Principal{f.otto, f.alex, f.omar} {
		if items := f.inbox(t, p); slices.ContainsFunc(items, func(i inventory.InboxItem) bool { return i.Dismissible }) {
			t.Errorf("%s's inbox holds the owner's notices: %+v", p.Name, items)
		}
	}
}

// White Tower's suspension of an agent tells the advisory committee and the
// operators, each person with their own copy, which they may dismiss (T11).
// The suspension writes its notices before it takes its version; one that
// does not happen writes none.
func TestAnAutomaticSuspensionTellsTheCommitteeAndTheOperators(t *testing.T) {
	f := setup(t)
	inv, versions := f.counting(`SELECT count(*) FROM whitetower.inbox_items WHERE kind = 'agent_suspended'`)
	a := f.inState(t, "invoice-triage", "active")
	f.setStatus(t, f.olivia, "inactive")
	suspend := func() bool {
		t.Helper()
		var moved bool
		if err := f.pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
			var err error
			moved, err = inv.SystemTransition(ctx, tx, a.ID, inventory.Cause{Action: "auto_suspend", Reason: "owner_inactive"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return moved
	}
	if !suspend() {
		t.Fatal("the agent was not suspended")
	}
	if got := versions.seen(); !slices.Equal(got, []int{2}) {
		t.Errorf("the suspension saw %v notices as it took its version, want 2", got)
	}
	both := f.member(t, "Bo Both", "advisory", "operator")
	for _, tt := range []struct {
		reader auth.Principal
		roles  []string
	}{
		{f.alex, []string{"advisory"}},
		{f.omar, []string{"operator"}},
		{both, []string{"advisory", "operator"}},
		{f.otto, nil},
		{f.uma, nil},
	} {
		var roles []string
		for _, i := range f.inbox(t, tt.reader) {
			if i.Kind == "agent_suspended" && i.SubjectID == a.ID && i.Dismissible {
				roles = append(roles, i.Role)
			}
		}
		slices.Sort(roles)
		if !slices.Equal(roles, tt.roles) {
			t.Errorf("%s holds the suspension for the roles %v, want %v", tt.reader.Name, roles, tt.roles)
		}
	}
	if suspend() {
		t.Fatal("a suspended agent was suspended again")
	}
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.inbox_items WHERE kind = 'agent_suspended'`); n != 2 {
		t.Errorf("%d notices of suspension, want 2", n)
	}
}

// A rejection and a retirement take the agent's requests to enable tooling
// out of the advisory committee's inbox, since the agent no longer changes;
// the requests stay pending, and other agents' requests stay in the inbox.
func TestARejectionOrARetirementTakesTheRequestsToEnableToolingOutOfTheInbox(t *testing.T) {
	f := setup(t)
	proposed := f.submitted(t, "proposed")
	retired := f.inState(t, "retired", "active")
	other := f.inState(t, "other", "active")
	requests := []uuid.UUID{
		f.toolingRequest(t, proposed.ID, f.olivia), f.toolingRequest(t, retired.ID, f.olivia), f.toolingRequest(t, other.ID, f.olivia),
	}
	if _, err := f.act(f.alex, proposed, "reject", "Not justified."); err != nil {
		t.Fatal(err)
	}
	if _, err := f.act(f.olivia, f.get(t, retired.ID), "retire", "No longer needed."); err != nil {
		t.Fatal(err)
	}
	items := f.inbox(t, f.alex)
	if holds(items, "tooling_request", requests[0]) || holds(items, "tooling_request", requests[1]) ||
		!holds(items, "tooling_request", requests[2]) {
		t.Errorf("the advisory committee's inbox holds %+v, want the other agent's request alone", items)
	}
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.tooling_requests WHERE status = 'pending'`); n != 3 {
		t.Errorf("%d requests pending, want 3", n)
	}
}

// A new primary owner, by a reassignment or an accepted transfer, takes over
// the former owner's reminder of the agent's review, before the change takes
// its version.
func TestANewPrimaryOwnerTakesOverTheReviewsReminder(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.inState(t, "invoice-triage", "active")
	r := f.openReview(t, a.ID)
	f.clk.Advance(r.DueAt.Add(-30 * day).Sub(f.clk.Now()))
	if err := f.runGuard(t); err != nil {
		t.Fatal(err)
	}
	inv, versions := f.counting(fmt.Sprintf(`SELECT count(*) FROM whitetower.inbox_items
		WHERE kind = 'review_due' AND principal_id = '%s' AND resolved_at IS NULL`, f.otto.ID))
	if _, err := inv.Reassign(ctx, f.omar, a.ID, f.get(t, a.ID).Version, uuid.MustParse(f.otto.ID), "Reorganization."); err != nil {
		t.Fatal(err)
	}
	if got := versions.seen(); !slices.Equal(got, []int{1}) {
		t.Errorf("the reassignment saw %v reminders of the new owner as it took its version, want 1", got)
	}
	if !holds(f.inbox(t, f.otto), "review_due", r.ID) || holds(f.inbox(t, f.olivia), "review_due", r.ID) {
		t.Error("the reminder did not go to the new primary owner")
	}
	transfer, err := f.inv.RequestTransfer(ctx, f.otto, a.ID, uuid.MustParse(f.olivia.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.inv.AcceptTransfer(ctx, f.olivia, a.ID, transfer.ID); err != nil {
		t.Fatal(err)
	}
	if !holds(f.inbox(t, f.olivia), "review_due", r.ID) || holds(f.inbox(t, f.otto), "review_due", r.ID) {
		t.Error("the reminder did not go to the owner who accepted the transfer")
	}
}

// itemOf returns the ID of the item of the kind given about the subject given
// in the caller's inbox.
func (f *fixture) itemOf(t *testing.T, caller auth.Principal, kind string, subject uuid.UUID) uuid.UUID {
	t.Helper()
	items := f.inbox(t, caller)
	i := slices.IndexFunc(items, func(i inventory.InboxItem) bool { return i.Kind == kind && i.SubjectID == subject })
	if i < 0 {
		t.Fatalf("%s's inbox holds no %s item about %s: %+v", caller.Name, kind, subject, items)
	}
	return items[i].ID
}

// Each person dismisses their own copy of a notice: it leaves their inbox,
// everyone else it reaches keeps theirs, and the audit log records who
// dismissed what. Dismissing it again changes and records nothing.
func TestEachPersonDismissesTheirOwnCopyOfANotice(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.inState(t, "invoice-triage", "active")
	ada := f.member(t, "Ada Advisory", "advisory")
	validated := f.itemOf(t, f.olivia, "agent_validated", a.ID)
	if err := f.inv.Dismiss(ctx, f.olivia, validated); err != nil {
		t.Fatal(err)
	}
	if holds(f.inbox(t, f.olivia), "agent_validated", a.ID) {
		t.Error("the owner's notice stayed in their inbox")
	}
	f.setStatus(t, f.olivia, "inactive")
	if !f.system(t, a.ID, inventory.Cause{Action: "auto_suspend", Reason: "owner_inactive"}) {
		t.Fatal("the agent was not suspended")
	}
	suspended := f.itemOf(t, f.alex, "agent_suspended", a.ID)
	f.clk.Advance(time.Minute)
	if err := f.inv.Dismiss(ctx, f.alex, suspended); err != nil {
		t.Fatal(err)
	}
	if holds(f.inbox(t, f.alex), "agent_suspended", a.ID) {
		t.Error("the notice stayed in the inbox of whoever dismissed it")
	}
	if !holds(f.inbox(t, ada), "agent_suspended", a.ID) || !holds(f.inbox(t, f.omar), "agent_suspended", a.ID) {
		t.Error("a dismissal took the notice out of someone else's inbox")
	}
	if at := scalar[time.Time](t, f, `SELECT dismissed_at FROM whitetower.inbox_dismissals WHERE item_id = $1`, suspended); !at.Equal(f.clk.Now()) {
		t.Errorf("dismissed at %s, want %s from the application's clock", at, f.clk.Now())
	}
	if err := f.inv.Dismiss(ctx, f.alex, suspended); err != nil {
		t.Fatalf("a second dismissal: %v", err)
	}
	dismissed := f.events(t, "whitetower.inbox.item_dismissed.v1")
	if len(dismissed) != 2 {
		t.Fatalf("%d dismissals recorded, want 2", len(dismissed))
	}
	for i, want := range []struct {
		item  uuid.UUID
		kind  string
		actor auth.Principal
		role  any
	}{
		{validated, "agent_validated", f.olivia, nil},
		{suspended, "agent_suspended", f.alex, "advisory"},
	} {
		e := dismissed[i]
		if e.subject == nil || *e.subject != a.ID || e.actorType != "human" || e.actorID != want.actor.ID ||
			e.data["item_id"] != want.item.String() || e.data["kind"] != want.kind || e.data["subject_type"] != "agent" ||
			e.data["subject_id"] != a.ID.String() || e.data["role"] != want.role {
			t.Errorf("dismissal %d: %+v", i, e)
		}
	}
}

// Security test ST-90: nobody dismisses another person's copy of a notice,
// an item they may not see or that is in no inbox, a work item, or anything
// from a break-glass session; a token without identity.me.read dismisses
// nothing. Each refusal records nothing, and whoever may not see an item
// learns no more than from one that does not exist.
func TestADismissalIsRefused(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.inState(t, "invoice-triage", "active")
	validated := f.itemOf(t, f.olivia, "agent_validated", a.ID)
	proposed := f.submitted(t, "proposed")
	work := f.itemOf(t, f.alex, "use_case_validation", proposed.ID)
	draft := f.propose(t, "draft")
	hidden := f.addItem(t, f.otto.ID, "agent_rejected", "agent", draft.ID, &draft.ID, f.clk.Now())
	handled := f.addItem(t, f.olivia.ID, "agent_changes_requested", "agent", a.ID, &a.ID, f.clk.Now())
	f.set(t, `UPDATE whitetower.inbox_items SET resolved_at = $2 WHERE id = $1`, handled, f.clk.Now())
	committee := f.addItem(t, "advisory", "agent_suspended", "agent", a.ID, &a.ID, f.clk.Now())

	missing := f.inv.Dismiss(ctx, f.olivia, uuid.Must(uuid.NewV7()))
	refused(t, missing, inventory.NotFound)
	user := f.otto
	user.Roles = []string{"user"}
	token := f.olivia
	token.Scopes = []string{"inventory.view"}
	custodian := f.olivia
	custodian.IsBreakglass = true
	custodian.Scopes = []string{"identity.me.read", "inventory.view"}
	for _, c := range []struct {
		name   string
		caller auth.Principal
		item   uuid.UUID
		kind   inventory.RefusalKind
	}{
		{"another person's copy", f.otto, validated, inventory.NotFound},
		{"a notice about an agent hidden from the reader", user, hidden, inventory.NotFound},
		{"a notice that someone handled", f.olivia, handled, inventory.NotFound},
		{"a notice to a role, by a service account that holds it", f.serviceAccount(t, "advisory"), committee, inventory.NotFound},
		{"work", f.alex, work, inventory.Conflict},
		{"a token without identity.me.read", token, validated, inventory.Forbidden},
		{"a break-glass session", custodian, validated, inventory.Forbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := f.inv.Dismiss(ctx, c.caller, c.item)
			refused(t, err, c.kind)
			if c.kind == inventory.NotFound && err.Error() != missing.Error() {
				t.Errorf("refused with %q, want the words of a missing item, %q", err, missing)
			}
		})
	}
	if n := scalar[int](t, f, `SELECT count(*) FROM whitetower.inbox_dismissals`); n != 0 {
		t.Errorf("%d dismissals stored, want none", n)
	}
	if n := len(f.events(t, "whitetower.inbox.item_dismissed.v1")); n != 0 {
		t.Errorf("%d dismissals recorded, want none", n)
	}
	if err := f.inv.Dismiss(ctx, f.otto, hidden); err != nil {
		t.Errorf("the owner's own notice about a draft: %v", err)
	}
}

// Security test ST-90: the database keeps each dismissal to a person's own
// copy of a notice, as the inventory does: it refuses the dismissal of work,
// of a notice that someone handled, of another person's copy and by a
// service account, and nothing deletes a dismissal. The kinds that the
// inventory shows as dismissible are those that the database lets a person
// dismiss.
func TestTheDatabaseKeepsEachDismissalToAPersonsOwnCopyOfANotice(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.propose(t, "invoice-triage")
	noticeKinds := []string{"agent_changes_requested", "agent_rejected", "agent_validated", "agent_suspended", "role_granted"}
	kinds := append([]string{
		"use_case_validation", "policy_approval", "review_due", "review_signoff", "halt_release", "ownership_transfer",
		"module_approval", "catalog_review", "tooling_request", "unblock_request",
	}, noticeKinds...)
	ids := map[string]uuid.UUID{}
	for _, kind := range kinds {
		ids[kind] = f.addItem(t, f.alex.ID, kind, "agent", a.ID, &a.ID, f.clk.Now())
	}
	dismissible := map[uuid.UUID]bool{}
	for _, i := range f.inbox(t, f.alex) {
		dismissible[i.ID] = i.Dismissible
	}
	dismiss := func(item uuid.UUID, by string) error {
		_, err := f.pool.Exec(ctx, `INSERT INTO whitetower.inbox_dismissals (item_id, principal_id, dismissed_at) VALUES ($1, $2, $3)`,
			item, uuid.MustParse(by), f.clk.Now())
		return err
	}
	code := func(err error) string {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return pgErr.Code
		}
		return fmt.Sprint(err)
	}
	for _, kind := range kinds {
		notice := slices.Contains(noticeKinds, kind)
		err := dismiss(ids[kind], f.alex.ID)
		switch {
		case dismissible[ids[kind]] != notice:
			t.Errorf("the inventory shows a %s item as dismissible: %t", kind, dismissible[ids[kind]])
		case notice && err != nil:
			t.Errorf("the database refuses the dismissal of a %s notice: %v", kind, err)
		case !notice && code(err) != "23000":
			t.Errorf("the dismissal of a %s item: %v, want integrity_constraint_violation", kind, err)
		}
	}
	others := f.addItem(t, f.olivia.ID, "agent_validated", "agent", a.ID, &a.ID, f.clk.Now())
	handled := f.addItem(t, f.alex.ID, "agent_rejected", "agent", a.ID, &a.ID, f.clk.Now())
	f.set(t, `UPDATE whitetower.inbox_items SET resolved_at = $2 WHERE id = $1`, handled, f.clk.Now())
	committee := f.addItem(t, "advisory", "agent_suspended", "agent", a.ID, &a.ID, f.clk.Now())
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"another person's copy", dismiss(others, f.alex.ID), "42501"},
		{"a notice that someone handled", dismiss(handled, f.alex.ID), "23000"},
		{"a service account", dismiss(committee, f.serviceAccount(t, "advisory").ID), "42501"},
	} {
		if got := code(c.err); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	if _, err := f.pool.Exec(ctx, `DELETE FROM whitetower.inbox_dismissals`); code(err) != "42501" {
		t.Errorf("the runtime role deletes a dismissal: %v", err)
	}
}
