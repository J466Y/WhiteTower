// Package modules is the registry of modules (plan P1-07.1, step 3;
// contracts, section 3): the modules that extend White Tower, each
// registered with its first manifest, and the manifests each is given, which
// are approved, declined and retired one by one (MAN-1, MAN-3, MAN-4,
// MAN-6). Every change commits with its audit event (AUD-01).
//
// Every writer follows one order, so that a refused request takes no lock,
// and the halt path never waits for a module's writer:
//
//  1. every check that can refuse the caller, without a lock;
//  2. the module's row, FOR NO KEY UPDATE, or, for a registration, the
//     advisory lock of the pending modules;
//  3. the module's state again, since it may have changed;
//  4. the rows of the module and its manifests, and, for a revocation, its
//     credentials, under their own lock.
//
// None of them locks an agent, its governance state or the governance
// version counter: what enforcement points see of a module waits for the
// bindings of a later part (P1-08's design note, sections 3 and 12).
package modules

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/modules/modulesdb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// RefusalKind says why the registry refuses a request, so that each API maps
// it to its own codes.
type RefusalKind int

const (
	// Invalid is a request that is malformed, such as a manifest that MAN-1
	// refuses.
	Invalid RefusalKind = iota + 1
	// TooLarge is a manifest larger than maxManifest.
	TooLarge
	// NotFound names a module or a manifest that does not exist.
	NotFound
	// Forbidden is a request that the caller may not make.
	Forbidden
	// Conflict is a request that the module's state does not allow.
	Conflict
)

// Refusal is a request that the registry refuses. Its detail tells the
// client why, names nothing internal, and never repeats what a manifest
// holds (threat model, T-10).
type Refusal struct {
	Kind   RefusalKind
	Detail string
}

func (r *Refusal) Error() string { return r.Detail }

func refuse(kind RefusalKind, format string, args ...any) *Refusal {
	return &Refusal{Kind: kind, Detail: fmt.Sprintf(format, args...)}
}

// pendingLockClass marks the transaction-level advisory lock that
// serializes the registrations of modules, so that the bound of pending
// modules holds: "WTmd" in ASCII. Like the credentials' ("WTcr"), the
// catalog's ("WTct"), the token keys' ("WTky") and the jobs' ("WTjb"), it
// takes the two-key form, whose second key here is 0. Nothing on the halt
// path takes it.
const pendingLockClass int32 = 0x57546d64

// The bounds of the registry (plan P1-07.1, decision 2), so that an operator
// who uploads in a loop fills neither the database nor the queue of
// approvals.
const (
	// maxPendingModules bounds the modules that wait for their first
	// approval, in the deployment.
	maxPendingModules = 100
	// maxPendingManifests bounds a module's pending manifests.
	maxPendingManifests = 5
	// maxInForce bounds a module's pending and approved manifests.
	maxInForce = 20
	// maxPage bounds a page of a list, as the public API does.
	maxPage = 200
)

// Credentials is what a module's revocation needs of the identity domain,
// which *agentid.Retirement satisfies.
type Credentials interface {
	// RevokeModule revokes every active credential of the module, in tx, by
	// the person given, at the time given, and records each revocation. It
	// takes the module's credential lock.
	RevokeModule(ctx context.Context, tx *db.Tx, moduleID, by uuid.UUID, at time.Time) error
}

// Options are what the registry needs from the rest of the core.
type Options struct {
	// DB holds the modules.
	DB *db.DB
	// Clock dates every change.
	Clock clock.Clock
	// Writer records the audit event of every change.
	Writer *audit.Writer
	// Authorizer decides who may manage modules.
	Authorizer auth.Authorizer
	// Catalog is the event catalog, whose emitters bind what a manifest may
	// emit (MAN-6).
	Catalog *audit.Catalog
	// Credentials revokes a revoked module's credentials.
	Credentials Credentials
}

// Modules is the registry of modules.
type Modules struct {
	db          *db.DB
	clk         clock.Clock
	writer      *audit.Writer
	authorizer  auth.Authorizer
	catalog     *audit.Catalog
	credentials Credentials
	schema      *jsonschema.Schema
	// names are the member names that the manifest schema defines, the only
	// names that a refusal may show of a manifest's location.
	names map[string]bool
}

// New returns the registry, with the manifest schema compiled.
func New(opts Options) (*Modules, error) {
	schema, names, err := compileSchema()
	if err != nil {
		return nil, fmt.Errorf("compiling the manifest schema: %w", err)
	}
	return &Modules{
		db: opts.DB, clk: opts.Clock, writer: opts.Writer, authorizer: opts.Authorizer, catalog: opts.Catalog,
		credentials: opts.Credentials, schema: schema, names: names,
	}, nil
}

// Module is a module as the API shows it.
type Module struct {
	ID uuid.UUID
	// Slug is the metadata.name of every manifest of the module.
	Slug string
	// Identity is agent or module, and Agents self, bound or all, as every
	// manifest of the module declares them.
	Identity     string
	Agents       string
	Status       string
	RegisteredAt time.Time
	RegisteredBy Actor
	ApprovedAt   *time.Time
	ApprovedBy   *Actor
	RevokedAt    *time.Time
	RevokedBy    *Actor
}

// Manifest is a manifest of a module as the API shows it.
type Manifest struct {
	ID       uuid.UUID
	ModuleID uuid.UUID
	// SHA256 is the SHA-256 of Canonical, in lowercase hexadecimal.
	SHA256           string
	Version          string
	DisplayName      *string
	Vendor           string
	Capabilities     []string
	ContractVersions []string
	Emits            []string
	// Status is pending, approved, declined or retired.
	Status     string
	UploadedAt time.Time
	UploadedBy Actor
	DecidedAt  *time.Time
	DecidedBy  *Actor
	RetiredAt  *time.Time
	RetiredBy  *Actor
	// Canonical is the manifest's RFC 8785 canonical JSON. Only
	// GetManifest returns it.
	Canonical []byte
}

// Actor is who changed a module or a manifest: a person, by pseudonymous
// ID, with their display name.
type Actor struct {
	Type        string
	ID          uuid.UUID
	DisplayName string
}

// statuses are the statuses of a module.
var statuses = []string{"pending", "approved", "revoked"}

// may refuses a caller who may not manage modules, and returns the caller's
// principal ID: whoever holds module.manage, within an API token's scopes
// and never in a break-glass session. A service account only reads, since
// a change of a module needs a person (plan P1-07.1, decision 7); what is
// to be done is named by what, for a change, and empty for a read. The
// Authorizer reads no database.
func (m *Modules) may(ctx context.Context, caller auth.Principal, what string) (uuid.UUID, error) {
	if caller.Kind == auth.ServiceAccount && what != "" {
		return uuid.Nil, refuse(Forbidden, "only a person may %s", what)
	}
	if err := m.authorizer.Authorize(ctx, &caller, string(authz.PermissionModuleManage)); err != nil {
		return uuid.Nil, refuse(Forbidden, "your roles do not permit this")
	}
	id, err := uuid.Parse(caller.ID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	return id, nil
}

// List returns a page of at most size of the modules, newest first, before
// the one given, of the status given or of any, and whether more follow.
func (m *Modules) List(ctx context.Context, caller auth.Principal, status *string, before *uuid.UUID, size int) ([]Module, bool, error) {
	if size < 1 || size > maxPage {
		return nil, false, fmt.Errorf("a page of %d modules: want 1 to %d", size, maxPage)
	}
	if _, err := m.may(ctx, caller, ""); err != nil {
		return nil, false, err
	}
	if status != nil && !slices.Contains(statuses, *status) {
		return nil, false, refuse(Invalid, "status must be pending, approved or revoked")
	}
	rows, err := modulesdb.New(m.db).ListModules(ctx, modulesdb.ListModulesParams{
		Status: status, Before: before, PageLimit: int32(size + 1), //nolint:gosec // G115: size is at most maxPage
	})
	if err != nil {
		return nil, false, fmt.Errorf("listing the modules: %w", err)
	}
	more := len(rows) > size
	if more {
		rows = rows[:size]
	}
	list := make([]Module, len(rows))
	for i, r := range rows {
		list[i] = moduleOf(modulesdb.GetModuleRow(r))
	}
	return list, more, nil
}

// Get returns the module.
func (m *Modules) Get(ctx context.Context, caller auth.Principal, id uuid.UUID) (*Module, error) {
	if _, err := m.may(ctx, caller, ""); err != nil {
		return nil, err
	}
	return m.get(ctx, id)
}

// ListManifests returns a page of at most size of the module's manifests,
// the latest upload first, before the one given, without their canonical
// JSON, and whether more follow.
func (m *Modules) ListManifests(ctx context.Context, caller auth.Principal, moduleID uuid.UUID, before *uuid.UUID, size int) ([]Manifest, bool, error) {
	if size < 1 || size > maxPage {
		return nil, false, fmt.Errorf("a page of %d manifests: want 1 to %d", size, maxPage)
	}
	if _, err := m.may(ctx, caller, ""); err != nil {
		return nil, false, err
	}
	q := modulesdb.New(m.db)
	if _, err := moduleState(ctx, q, moduleID); err != nil {
		return nil, false, err
	}
	rows, err := q.ListManifests(ctx, modulesdb.ListManifestsParams{
		ModuleID: moduleID, Before: before, PageLimit: int32(size + 1), //nolint:gosec // G115: size is at most maxPage
	})
	if err != nil {
		return nil, false, fmt.Errorf("listing the module's manifests: %w", err)
	}
	more := len(rows) > size
	if more {
		rows = rows[:size]
	}
	list := make([]Manifest, len(rows))
	for i, r := range rows {
		list[i] = manifestOf(modulesdb.GetManifestRow{
			ID: r.ID, ModuleID: r.ModuleID, Sha256: r.Sha256, ModuleVersion: r.ModuleVersion,
			DisplayName: r.DisplayName, Vendor: r.Vendor, Capabilities: r.Capabilities,
			ContractVersions: r.ContractVersions, Emits: r.Emits, Status: r.Status,
			UploadedAt: r.UploadedAt, UploadedBy: r.UploadedBy, UploadedByKind: r.UploadedByKind, UploadedByName: r.UploadedByName,
			DecidedAt: r.DecidedAt, DecidedBy: r.DecidedBy, DecidedByKind: r.DecidedByKind, DecidedByName: r.DecidedByName,
			RetiredAt: r.RetiredAt, RetiredBy: r.RetiredBy, RetiredByKind: r.RetiredByKind, RetiredByName: r.RetiredByName,
		})
	}
	return list, more, nil
}

// GetManifest returns the module's manifest, with its canonical JSON.
func (m *Modules) GetManifest(ctx context.Context, caller auth.Principal, moduleID, manifestID uuid.UUID) (*Manifest, error) {
	if _, err := m.may(ctx, caller, ""); err != nil {
		return nil, err
	}
	return m.getManifest(ctx, moduleID, manifestID)
}

// get returns the module, as a change returns it once it has committed.
func (m *Modules) get(ctx context.Context, id uuid.UUID) (*Module, error) {
	row, err := modulesdb.New(m.db).GetModule(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, refuse(NotFound, "no module has this ID")
	}
	if err != nil {
		return nil, fmt.Errorf("reading the module: %w", err)
	}
	mod := moduleOf(row)
	return &mod, nil
}

// getManifest returns the module's manifest, with its canonical JSON.
func (m *Modules) getManifest(ctx context.Context, moduleID, manifestID uuid.UUID) (*Manifest, error) {
	row, err := modulesdb.New(m.db).GetManifest(ctx, modulesdb.GetManifestParams{ID: manifestID, ModuleID: moduleID})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, refuse(NotFound, "the module has no manifest with this ID")
	}
	if err != nil {
		return nil, fmt.Errorf("reading the manifest: %w", err)
	}
	man := manifestOf(row)
	man.Canonical = row.Canonical
	return &man, nil
}

// moduleOf is a row of the modules as the API shows it.
func moduleOf(r modulesdb.GetModuleRow) Module {
	return Module{
		ID: r.ID, Slug: r.Slug, Identity: r.Identity, Agents: r.Agents, Status: r.Status,
		RegisteredAt: r.RegisteredAt, RegisteredBy: Actor{Type: r.RegisteredByKind, ID: r.RegisteredBy, DisplayName: r.RegisteredByName},
		ApprovedAt: r.ApprovedAt, ApprovedBy: actorOf(r.ApprovedBy, r.ApprovedByKind, r.ApprovedByName),
		RevokedAt: r.RevokedAt, RevokedBy: actorOf(r.RevokedBy, r.RevokedByKind, r.RevokedByName),
	}
}

// manifestOf is a row of the manifests as the API shows it, without its
// canonical JSON.
func manifestOf(r modulesdb.GetManifestRow) Manifest {
	return Manifest{
		ID: r.ID, ModuleID: r.ModuleID, SHA256: hex.EncodeToString(r.Sha256), Version: r.ModuleVersion,
		DisplayName: r.DisplayName, Vendor: r.Vendor, Capabilities: r.Capabilities,
		ContractVersions: r.ContractVersions, Emits: r.Emits, Status: r.Status,
		UploadedAt: r.UploadedAt, UploadedBy: Actor{Type: r.UploadedByKind, ID: r.UploadedBy, DisplayName: r.UploadedByName},
		DecidedAt: r.DecidedAt, DecidedBy: actorOf(r.DecidedBy, r.DecidedByKind, r.DecidedByName),
		RetiredAt: r.RetiredAt, RetiredBy: actorOf(r.RetiredBy, r.RetiredByKind, r.RetiredByName),
	}
}

// actorOf is who a row names, when it names someone.
func actorOf(id *uuid.UUID, kind, name *string) *Actor {
	if id == nil || kind == nil || name == nil {
		return nil
	}
	return &Actor{Type: *kind, ID: *id, DisplayName: *name}
}
