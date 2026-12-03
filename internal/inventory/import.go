package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/inventory/inventorydb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// The bounds of an import (plan P1-04, step 11; the review of 2026-12-03).
const (
	// importsAtOnce bounds the imports and dry runs that run at once on a
	// replica, each holding its file in memory; a caller runs one at a time.
	importsAtOnce = 2
	// importDeadline bounds an import, from reading its file to its last
	// agent: an import that runs out of it stops, and the same file imported
	// again finishes it.
	importDeadline = 2 * time.Minute
	// importRecheck is how often, at most, an import authenticates its
	// request again between two agents, on the inventory's clock.
	importRecheck = time.Second
	// importIdle is how long the session that holds the imports' lock may
	// run no statement before the database ends it, and the lock with it:
	// the import pings it before each agent.
	importIdle = 30 * time.Second
	// importPing bounds a ping of that session, and the release of its
	// lock.
	importPing = 5 * time.Second
)

// importLock is the key of the session-level advisory lock that lets one
// import run at a time in the deployment, from its first agent to its last:
// a change to many agents runs one job at a time (the design of the halt
// path, section 2). An import takes it on a session of its own, and refuses
// to run beside another rather than wait for it. It is "WTimport" in ASCII,
// a key of the one-key form apart from the migrations' lock
// (internal/platform/db) and govstate.SelectorHaltsLock. Nothing on the halt
// path takes it.
const importLock int64 = 0x5754696d706f7274

// importsBusy is the refusal of the gate of imports, and of an import while
// another runs.
const importsBusy = "another import runs, or too many do: retry in a moment"

// noOwner is the refusal of an owner's email address that does not name
// exactly one active person with the owner role, whatever the reason, so
// that an import tells no more of who holds an address than whether one
// person who may own agents does.
const noOwner = "ownerEmail does not name exactly one active person with the owner role"

// The outcomes of an agent of an import, and of the offer of its ownership.
const (
	ImportCreated   = "created"
	ImportUpdated   = "updated"
	ImportUnchanged = "unchanged"
	ImportRefused   = "refused"

	TransferOffered = "offered"
	TransferPending = "pending"
	TransferRefused = "refused"
)

// ImportResult is what an import did, or what a dry run would do, agent by
// agent, in the order of the file.
type ImportResult struct {
	DryRun bool
	Agents []ImportOutcome
}

// ImportOutcome is what an import did with one agent of its file.
type ImportOutcome struct {
	Slug string
	// Outcome is ImportCreated, ImportUpdated, ImportUnchanged or
	// ImportRefused.
	Outcome string
	// ID is the agent's, but on a refusal.
	ID uuid.UUID
	// Changed are the members that an update changed, by their names in the
	// API.
	Changed []string
	// Transfer is the offer of the agent's ownership to the person that the
	// file names, if one was made or found pending.
	Transfer *ImportTransfer
	// Refusal says why the agent was refused.
	Refusal *Refusal
}

// ImportTransfer is the offer of an agent's ownership that an import made,
// or found pending, to the person that its file names.
type ImportTransfer struct {
	// Outcome is TransferOffered, TransferPending or TransferRefused.
	Outcome string
	// ID is the transfer's, but in a dry run and on a refusal.
	ID uuid.UUID
	// Refusal says why the offer was refused once the agent was imported.
	Refusal *Refusal
}

// Import proposes and edits the agents of a YAML file, keyed on their slugs
// (INV-10), and returns what it did with each one; with dryRun, it writes
// nothing and says what it would do. An import grants nothing that the API's
// own operations would not: an agent whose slug is new is proposed as Propose
// proposes it, with the source imported; an agent whose slug exists is
// edited as Edit edits it, at the version that the import read, with the
// members that the file gives; and the agent's ownership is offered to the
// person that the file names, as RequestTransfer offers it. Each agent is
// imported in transactions of its own, so that a halt waits behind at most
// one of them (the design of the halt path, section 2).
//
// It checks the caller, lets them through the gate of imports, then reads
// the file, at most 1 MiB, which a refusal of any of it refuses whole. An
// import then takes the deployment's one place for imports, and both record
// the import in the audit log, in a transaction of their own, before they
// read any agent; one that cannot be recorded is refused. Before the first
// agent, and then at most once a second, recheck authenticates the request
// again, and an error from it stops the import; recheck is never nil. An
// error that is not a refusal of an agent stops the import too: what it
// imported stays, and the same file imported again finishes it.
func (inv *Inventory) Import(ctx context.Context, caller auth.Principal, file io.Reader, dryRun bool,
	recheck func(context.Context) error,
) (*ImportResult, error) {
	if err := inv.mayPropose(ctx, caller); err != nil {
		return nil, err
	}
	callerID, err := uuid.Parse(caller.ID)
	if err != nil {
		return nil, fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	importing, cancel := context.WithTimeout(ctx, inv.importDeadline)
	defer cancel()
	result, err := inv.importWithin(importing, caller, callerID, file, dryRun, recheck)
	if err != nil && importing.Err() != nil && ctx.Err() == nil {
		return nil, refuse(TimedOut, "the import ran out of time: import the same file again to finish it")
	}
	return result, err
}

// importWithin makes the import of Import, within its deadline.
func (inv *Inventory) importWithin(ctx context.Context, caller auth.Principal, callerID uuid.UUID, file io.Reader, dryRun bool,
	recheck func(context.Context) error,
) (*ImportResult, error) {
	leave, err := inv.imports.enter(caller.ID)
	if err != nil {
		return nil, err
	}
	defer leave()
	data, err := io.ReadAll(io.LimitReader(file, maxImportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading the file: %w", err)
	}
	agents, err := readImport(data)
	if err != nil {
		return nil, err
	}
	run := &importRun{inv: inv, caller: caller, callerID: callerID, dryRun: dryRun, recheck: recheck}
	if !dryRun {
		if run.session, err = inv.holdImports(ctx); err != nil {
			return nil, err
		}
		defer run.session.release()
	}
	return run.all(ctx, data, agents)
}

// importRun is an import under way.
type importRun struct {
	inv      *Inventory
	caller   auth.Principal
	callerID uuid.UUID
	dryRun   bool
	// session holds the imports' lock; a dry run takes none.
	session *importSession
	recheck func(context.Context) error
	// checked is when recheck last ran, on the inventory's clock.
	checked time.Time
}

// all records the import, then imports its agents one after the other.
func (run *importRun) all(ctx context.Context, data []byte, agents []importedAgent) (*ImportResult, error) {
	inv := run.inv
	if err := inv.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		return inv.writer.Record(ctx, tx, audit.Event{
			Type: "whitetower.inventory.imported.v1",
			Data: map[string]any{
				"actor":       actorOf(run.caller),
				"dry_run":     run.dryRun,
				"file_sha256": digest(string(data)),
				"agents":      len(agents),
			},
		})
	}); err != nil {
		return nil, fmt.Errorf("recording the import: %w", err)
	}
	result := &ImportResult{DryRun: run.dryRun, Agents: make([]ImportOutcome, 0, len(agents))}
	for i := range agents {
		if err := run.ready(ctx); err != nil {
			return nil, err
		}
		outcome, err := run.one(ctx, &agents[i])
		if err != nil {
			return nil, fmt.Errorf("the import stopped at agent %d of %d: %w", i+1, len(agents), err)
		}
		result.Agents = append(result.Agents, outcome)
	}
	return result, nil
}

// ready checks, before an agent, that the import still holds its place, and
// that its request still authenticates and may import: always before the
// first agent, then at most once every importRecheck.
func (run *importRun) ready(ctx context.Context) error {
	if run.session != nil {
		if err := run.session.check(ctx); err != nil {
			return fmt.Errorf("the session that holds the imports' lock: %w", err)
		}
	}
	now := run.inv.clk.Now()
	if !run.checked.IsZero() && now.Sub(run.checked) < importRecheck {
		return nil
	}
	run.checked = now
	return run.recheck(ctx)
}

// one imports one agent of the file, or says what a dry run would do with
// it. A refusal of the agent is its outcome; any other error stops the
// import.
func (run *importRun) one(ctx context.Context, a *importedAgent) (ImportOutcome, error) {
	out := ImportOutcome{Slug: a.proposal.Slug}
	refused := func(err error) (ImportOutcome, error) {
		var r *Refusal
		if !errors.As(err, &r) {
			return out, err
		}
		return ImportOutcome{Slug: out.Slug, Outcome: ImportRefused, Refusal: r}, nil
	}
	q := inventorydb.New(run.inv.db)
	id, err := q.AgentIDBySlug(ctx, a.proposal.Slug)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return run.create(ctx, q, a, out, refused)
	case err != nil:
		return out, fmt.Errorf("finding the agent by its slug: %w", err)
	}
	return run.update(ctx, q, a, id, out, refused)
}

// create proposes an agent whose slug is new, as Propose does, and offers its
// ownership to the person that the file names, if it is not the caller.
// Everything that can refuse the agent, the offer included, is checked
// before it is written, so that an agent whose offer would be refused is not
// created.
func (run *importRun) create(ctx context.Context, q *inventorydb.Queries, a *importedAgent, out ImportOutcome,
	refused func(error) (ImportOutcome, error),
) (ImportOutcome, error) {
	inv := run.inv
	draft, err := a.proposal.draft()
	if err != nil {
		return refused(err)
	}
	if err := checkCategories(ctx, q, draft.DataCategories); err != nil {
		return refused(err)
	}
	if err := checkUseCase(ctx, q, draft.UseCaseID); err != nil {
		return refused(err)
	}
	to, offer, err := run.owner(ctx, q, a)
	if err != nil {
		return refused(err)
	}
	if offer && to != run.callerID {
		// The caller offers the ownership of the agent they will own, as
		// RequestTransfer lets its primary owner do.
		if err := inv.authorize(ctx, run.caller, authz.PermissionAgentMetadataEdit, authz.Relationship{IsOwner: true}); err != nil {
			return refused(err)
		}
	} else {
		offer = false
	}
	out.Outcome = ImportCreated
	if run.dryRun {
		if offer {
			out.Transfer = &ImportTransfer{Outcome: TransferOffered}
		}
		return out, nil
	}
	if out.ID, err = inv.propose(ctx, run.caller, draft, "imported"); err != nil {
		return refused(err)
	}
	if offer {
		if out.Transfer, err = run.offer(ctx, out.ID, to); err != nil {
			return out, err
		}
	}
	return out, nil
}

// update edits an agent whose slug exists, as Edit does, at the version that
// the import read, with the members of the file that differ from the
// agent's, and offers its ownership to the person that the file names, as
// RequestTransfer does. Everything that can refuse the agent, the offer
// included, is checked first, in Edit's order, so that an agent whose offer
// would be refused is not edited. An agent that the file does not change
// opens no transaction.
func (run *importRun) update(ctx context.Context, q *inventorydb.Queries, a *importedAgent, id uuid.UUID, out ImportOutcome,
	refused func(error) (ImportOutcome, error),
) (ImportOutcome, error) {
	inv := run.inv
	before, err := inv.load(ctx, q, id)
	if err != nil {
		return refused(err)
	}
	// Whoever may not see the agent learns no more than a proposal of its
	// slug would tell them.
	if err := visible(run.caller, before.LifecycleState, "agent"); err != nil {
		return refused(refuse(Conflict, "the slug %s is taken", before.Slug))
	}
	if err := inv.mayEdit(ctx, q, run.caller, run.callerID, before); err != nil {
		return refused(err)
	}
	ch, changed := a.changes.narrowed(before)
	if _, err := checkEdit(ctx, q, before, ch); err != nil {
		return refused(err)
	}
	if a.proposal.Kind != before.Kind {
		return refused(refuse(Conflict, "an agent's kind never changes"))
	}
	to, offer, err := run.owner(ctx, q, a)
	if err != nil {
		return refused(err)
	}
	var transfer *ImportTransfer
	switch t := before.PendingTransfer; {
	case !offer || to == before.PrimaryOwner.ID:
		offer = false
	case t != nil && t.To.ID == to:
		offer = false
		transfer = &ImportTransfer{Outcome: TransferPending}
		if !run.dryRun {
			transfer.ID = t.ID
		}
	default:
		if err := inv.mayOffer(ctx, run.caller, run.callerID, before); err != nil {
			return refused(err)
		}
		if t != nil {
			return refused(refuse(Conflict, "the agent already has a pending ownership transfer"))
		}
	}
	out.ID, out.Transfer = before.ID, transfer
	out.Outcome = ImportUnchanged
	if len(changed) > 0 {
		out.Outcome, out.Changed = ImportUpdated, changed
	}
	if run.dryRun {
		if offer {
			out.Transfer = &ImportTransfer{Outcome: TransferOffered}
		}
		return out, nil
	}
	if len(changed) > 0 {
		if err := inv.edit(ctx, run.caller, id, before.Version, ch); err != nil {
			return refused(err)
		}
	}
	if offer {
		if out.Transfer, err = run.offer(ctx, id, to); err != nil {
			return out, err
		}
	}
	return out, nil
}

// owner returns the person that the agent's ownerEmail names, and whether
// the file names one.
func (run *importRun) owner(ctx context.Context, q *inventorydb.Queries, a *importedAgent) (uuid.UUID, bool, error) {
	if a.ownerEmail == nil {
		return uuid.Nil, false, nil
	}
	to, err := run.inv.namedOwner(ctx, q, *a.ownerEmail)
	return to, err == nil, err
}

// offer offers the agent's ownership to the person given, as
// RequestTransfer does, once the agent is imported. A refusal of the offer
// is its outcome, and one that concerns the person keeps the words of
// noOwner; any other error stops the import.
func (run *importRun) offer(ctx context.Context, agentID, to uuid.UUID) (*ImportTransfer, error) {
	id, err := run.inv.requestTransfer(ctx, run.caller, agentID, to)
	var r *Refusal
	switch {
	case err == nil:
		return &ImportTransfer{Outcome: TransferOffered, ID: id}, nil
	case errors.As(err, &r) && r.Kind == Invalid:
		return &ImportTransfer{Outcome: TransferRefused, Refusal: refuse(Invalid, noOwner)}, nil
	case errors.As(err, &r):
		return &ImportTransfer{Outcome: TransferRefused, Refusal: r}, nil
	}
	return nil, err
}

// namedOwner returns the person that an import names by email address: the
// one active person who holds the address, exactly as the identity provider
// gave it, and who may own agents. Anything else is refused with noOwner.
func (inv *Inventory) namedOwner(ctx context.Context, q *inventorydb.Queries, email string) (uuid.UUID, error) {
	ids, err := q.PeopleByEmail(ctx, &email)
	if err != nil {
		return uuid.Nil, fmt.Errorf("reading the people who hold an email address: %w", err)
	}
	if len(ids) != 1 {
		return uuid.Nil, refuse(Invalid, noOwner)
	}
	if err := inv.canOwn(ctx, q, ids[0]); err != nil {
		var r *Refusal
		if errors.As(err, &r) {
			return uuid.Nil, refuse(Invalid, noOwner)
		}
		return uuid.Nil, err
	}
	return ids[0], nil
}

// narrowed returns the changes whose values differ from those of the agent,
// and the names of their members in the API, in the order of its schema: an
// edit then takes the selector halts' lock only when it changes the labels or
// the risk tier, and an import says what it changed.
func (ch AgentChanges) narrowed(a *Agent) (AgentChanges, []string) {
	var out AgentChanges
	var names []string
	text := func(name string, change *string, value string, dst **string) {
		if change != nil && *change != value {
			*dst = change
			names = append(names, name)
		}
	}
	list := func(name string, change *[]string, value []string, dst **[]string) {
		if change != nil && !slices.Equal(*change, value) {
			*dst = change
			names = append(names, name)
		}
	}
	text("name", ch.Name, a.Name, &out.Name)
	text("description", ch.Description, a.Description, &out.Description)
	text("vendor", ch.Vendor, a.Vendor, &out.Vendor)
	text("framework", ch.Framework, a.Framework, &out.Framework)
	text("deploymentLocation", ch.DeploymentLocation, a.DeploymentLocation, &out.DeploymentLocation)
	list("environments", ch.Environments, a.Environments, &out.Environments)
	text("riskTier", ch.RiskTier, a.RiskTier, &out.RiskTier)
	text("aiActClassification", ch.AIActClassification, a.AIActClassification, &out.AIActClassification)
	list("dataCategories", ch.DataCategories, a.DataCategories, &out.DataCategories)
	if ch.UseCaseID != nil && *ch.UseCaseID != a.UseCaseID {
		out.UseCaseID = ch.UseCaseID
		names = append(names, "useCaseId")
	}
	if ch.Labels != nil && !maps.Equal(*ch.Labels, a.Labels) {
		out.Labels = ch.Labels
		names = append(names, "labels")
	}
	if ch.Harness != nil && (a.Harness == nil || *ch.Harness != *a.Harness) {
		out.Harness = ch.Harness
		names = append(names, "harness")
	}
	text("haltMode", ch.HaltMode, a.HaltMode, &out.HaltMode)
	if ch.DrillEligible != nil && *ch.DrillEligible != a.DrillEligible {
		out.DrillEligible = ch.DrillEligible
		names = append(names, "drillEligible")
	}
	return out, names
}

// importSession holds the imports' lock on a session of its own, outside
// the pool, for one import.
type importSession struct {
	conn *pgx.Conn
}

// holdImports takes the imports' lock, unless another import holds it: the
// import is then refused, rather than made to wait.
func (inv *Inventory) holdImports(ctx context.Context) (*importSession, error) {
	conn, err := inv.db.Connect(ctx, "import", importIdle)
	if err != nil {
		return nil, fmt.Errorf("opening the session of the imports' lock: %w", err)
	}
	s := &importSession{conn: conn}
	locked, err := inventorydb.New(conn).TryImportLock(ctx, importLock)
	if err != nil {
		s.release()
		return nil, fmt.Errorf("taking the imports' lock: %w", err)
	}
	if !locked {
		s.release()
		return nil, refuse(Busy, "%s", importsBusy)
	}
	return s, nil
}

// check reports whether the session still answers, and so still holds the
// lock: a session that the database ended let go of it.
func (s *importSession) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, importPing)
	defer cancel()
	return s.conn.Ping(ctx)
}

// release lets go of the lock and closes the session, which lets go of it
// anyway.
func (s *importSession) release() {
	ctx, cancel := context.WithTimeout(context.Background(), importPing)
	defer cancel()
	_ = inventorydb.New(s.conn).ImportUnlock(ctx, importLock)
	_ = s.conn.Close(ctx)
}
