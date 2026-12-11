package agentid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/agentid/agentiddb"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/logging"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// The credentials of agents and modules (plan P1-05, step 3; AID-02, AID-05,
// AID-06): the public keys they sign their token requests with, each named
// by its RFC 7638 thumbprint, the kid of its assertions. The client ID is
// the agent's ID, or the module's.
//
// Every writer of a holder's credentials follows one order, so that a
// refused request takes no lock, and a halt never waits for a credential
// writer (the design of the halt path, section 2; plan P1-05, decision 7b):
//
//  1. every check that can refuse the caller, without a lock;
//  2. the holder's advisory lock, which only credential writers and the
//     retirement of the agent (T14) take;
//  3. the holder's state again, with a plain read, and the caller again,
//     since both may have changed;
//  4. the credential rows, by an insert or an update.
//
// None of them locks the agent's row or its governance state, nor takes the
// governance version counter: enforcement points see nothing of a
// credential. A registration that races a retirement either commits first,
// and the retirement revokes it, or waits for the retirement, then finds the
// agent retired.

// credentialLockClass marks the transaction-level advisory locks that
// serialize, for one agent or module, the writers of its credentials and the
// retirement of the agent or the revocation of the module: "WTcr" in ASCII.
// Like the catalog's ("WTct"), the token keys' ("WTky"), the modules'
// ("WTmd") and the jobs' ("WTjb"), they take the two-key form, whose second
// key here is a hash of the holder's ID. Nothing on the halt path takes it.
const credentialLockClass int32 = 0x57546372

// maxActive bounds a holder's active credentials, expired ones included, so
// that a retirement revokes a bounded number of them in its transaction.
const maxActive = 10

// maxPage bounds a page of a list, as the public API does.
const maxPage = 200

// The environments that a credential's tokens may carry (AID-04).
var environments = []string{"production", "non_production"}

// takesCredentials are the lifecycle states in which an agent takes a new
// credential: those in which a token can be, or has been, issued to it
// (plan P1-05, decision 11). A suspended agent may need to rotate a key it
// lost.
var takesCredentials = []string{"validated", "ready", "active", "suspended"}

// Agents is what the credentials need of the inventory, which
// *inventory.Inventory satisfies.
type Agents interface {
	// IsOwner reports whether the principal is the agent's primary owner or
	// one of its delegates: the own scope of the permission matrix.
	IsOwner(ctx context.Context, agentID, principalID uuid.UUID) (bool, error)
	// IsOwnerIn is IsOwner as tx reads it, on tx's connection.
	IsOwnerIn(ctx context.Context, tx *db.Tx, agentID, principalID uuid.UUID) (bool, error)
}

// Options are what the credentials need from the rest of the core.
type Options struct {
	// DB holds the credentials.
	DB *db.DB
	// Clock dates every change.
	Clock clock.Clock
	// Writer records the audit event of every change.
	Writer *audit.Writer
	// Authorizer decides what each caller may do with each agent's
	// credentials.
	Authorizer auth.Authorizer
	// Agents tells who owns an agent.
	Agents Agents
	// Bus tells every replica of a revocation, once it commits.
	Bus    notify.Bus
	Logger *slog.Logger
}

// Credentials keeps the credentials of agents and modules.
type Credentials struct {
	db         *db.DB
	clk        clock.Clock
	writer     *audit.Writer
	authorizer auth.Authorizer
	agents     Agents
	announce   announcer
}

// New returns the credentials.
func New(opts Options) *Credentials {
	return &Credentials{
		db: opts.DB, clk: opts.Clock, writer: opts.Writer, authorizer: opts.Authorizer, agents: opts.Agents,
		announce: announcer{bus: opts.Bus, logger: opts.Logger},
	}
}

// CredentialsChannel is the channel on which a revocation of credentials is
// announced, once it commits: each replica's KeySet subscribes to it, and
// reads at once the credentials revoked, whose live tokens its verifier
// refuses.
const CredentialsChannel = "machine_credentials"

// announcer tells every replica that credentials were revoked.
type announcer struct {
	bus    notify.Bus
	logger *slog.Logger
}

// revoked announces the revocations of tx once it commits, in a statement
// of its own (docs/development/internals.md): never inside the
// transaction, since the retirement of an agent (T14) revokes in a
// transaction that holds the governance version counter, which must never
// wait for PostgreSQL's notification lock as it commits. A notification only
// asks the replicas to read sooner, so a failure leaves the revocation as it
// is: they read it within refreshEvery.
func (a announcer) revoked(tx *db.Tx) {
	tx.AfterCommit(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, announceTimeout)
		defer cancel()
		if err := a.bus.PublishCommitted(ctx, CredentialsChannel, "revoked"); err != nil {
			a.logger.WarnContext(ctx, "credentials: announcing a revocation failed; the replicas read it within 10 seconds",
				"error", err.Error())
		}
	})
}

// Credential is a credential as the API shows it.
type Credential struct {
	// ID orders the credentials of a holder, newest last; the API names a
	// credential by its thumbprint.
	ID          uuid.UUID
	Thumbprint  string
	Algorithm   string
	Environment string
	// Status is active or revoked. An expired credential stays active until
	// it is revoked, and obtains no token.
	Status    string
	PublicJWK map[string]string
	CreatedAt time.Time
	CreatedBy Actor
	ExpiresAt *time.Time
	RevokedAt *time.Time
	RevokedBy *Actor
	// RevocationReason is revoked, rotated, agent_retired or module_revoked;
	// empty while the credential is active.
	RevocationReason string
	LastUsedAt       *time.Time
}

// Actor is who registered or revoked a credential: a person or a service
// account, by pseudonymous ID, with its display name.
type Actor struct {
	Type        string
	ID          uuid.UUID
	DisplayName string
}

// holder is whose credentials a change concerns: an agent or a module.
type holder struct {
	kind string // agent or module
	id   uuid.UUID
}

// subject is the subject of the holder's events: the agent, for an agent's
// credential, and none for a module's.
func (h holder) subject() string {
	if h.kind == "agent" {
		return h.id.String()
	}
	return ""
}

// List returns a page of at most size of the agent's credentials, newest
// first, before the one given, and whether more follow. Only whoever
// manages the agent's credentials lists them, never a service account.
func (c *Credentials) List(ctx context.Context, caller auth.Principal, agentID uuid.UUID, before *uuid.UUID, size int) ([]Credential, bool, error) {
	if size < 1 || size > maxPage {
		return nil, false, fmt.Errorf("a page of %d credentials: want 1 to %d", size, maxPage)
	}
	if _, err := c.mayManage(ctx, nil, caller, agentID, "list"); err != nil {
		return nil, false, err
	}
	rows, err := agentiddb.New(c.db).ListAgentCredentials(ctx, agentiddb.ListAgentCredentialsParams{
		AgentID: agentID, Before: before, PageLimit: int32(size + 1), //nolint:gosec // G115: size is at most maxPage
	})
	if err != nil {
		return nil, false, fmt.Errorf("listing the agent's credentials: %w", err)
	}
	more := len(rows) > size
	if more {
		rows = rows[:size]
	}
	list := make([]Credential, len(rows))
	for i, r := range rows {
		if list[i], err = credentialOf(agentiddb.GetCredentialRow(r)); err != nil {
			return nil, false, err
		}
	}
	return list, more, nil
}

// Register registers a public key as a credential of the agent, with the
// environment of its tokens and an optional expiry. Only a person who
// manages the agent's credentials registers one, for an agent that takes
// new credentials, with at most maxActive active at once; a key registered
// already, to this holder or another, is refused.
func (c *Credentials) Register(ctx context.Context, caller auth.Principal, agentID uuid.UUID, key KeyInput, environment string, expiresAt *time.Time) (*Credential, error) {
	state, err := c.mayManage(ctx, nil, caller, agentID, "register")
	if err != nil {
		return nil, err
	}
	if err := takesNew(state); err != nil {
		return nil, err
	}
	pub, expiry, err := c.newKey(key, expiresAt)
	if err != nil {
		return nil, err
	}
	if err := checkEnvironment(environment); err != nil {
		return nil, err
	}
	h := holder{kind: "agent", id: agentID}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := lockHolder(ctx, q, agentID); err != nil {
			return err
		}
		// The agent's state and its owners may have changed before the lock.
		state, err := c.mayManage(ctx, tx, caller, agentID, "register")
		if err != nil {
			return err
		}
		if err := takesNew(state); err != nil {
			return err
		}
		return c.insert(ctx, tx, h, pub, environment, expiry, caller, "")
	})
	if err != nil {
		return nil, err
	}
	return c.get(ctx, h, pub.Thumbprint)
}

// RegisterForModule registers a public key as a credential of the module,
// with the environment of its tokens and an optional expiry, as for an
// agent: every module credential carries an environment, which an
// enforcement point that authenticates as its module takes (the design of
// the halt path, decision 7). Only a person who manages modules registers
// one, for an approved module whose instances authenticate as the module.
func (c *Credentials) RegisterForModule(ctx context.Context, caller auth.Principal, moduleID uuid.UUID, key KeyInput, environment string, expiresAt *time.Time) (*Credential, error) {
	if err := c.mayManageModules(ctx, caller, "register"); err != nil {
		return nil, err
	}
	q := agentiddb.New(c.db)
	if err := approvedModule(ctx, q, moduleID); err != nil {
		return nil, err
	}
	pub, expiry, err := c.newKey(key, expiresAt)
	if err != nil {
		return nil, err
	}
	if err := checkEnvironment(environment); err != nil {
		return nil, err
	}
	h := holder{kind: "module", id: moduleID}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := lockHolder(ctx, q, moduleID); err != nil {
			return err
		}
		if err := approvedModule(ctx, q, moduleID); err != nil {
			return err
		}
		return c.insert(ctx, tx, h, pub, environment, expiry, caller, "")
	})
	if err != nil {
		return nil, err
	}
	return c.get(ctx, h, pub.Thumbprint)
}

// ListForModule returns a page of at most size of the module's
// credentials, newest first, before the one given, and whether more follow.
// Only a person who manages modules lists them, never a service account.
func (c *Credentials) ListForModule(ctx context.Context, caller auth.Principal, moduleID uuid.UUID, before *uuid.UUID, size int) ([]Credential, bool, error) {
	if size < 1 || size > maxPage {
		return nil, false, fmt.Errorf("a page of %d credentials: want 1 to %d", size, maxPage)
	}
	if err := c.mayManageModules(ctx, caller, "list"); err != nil {
		return nil, false, err
	}
	q := agentiddb.New(c.db)
	if _, err := moduleOf(ctx, q, moduleID); err != nil {
		return nil, false, err
	}
	rows, err := q.ListModuleCredentials(ctx, agentiddb.ListModuleCredentialsParams{
		ModuleID: moduleID, Before: before, PageLimit: int32(size + 1), //nolint:gosec // G115: size is at most maxPage
	})
	if err != nil {
		return nil, false, fmt.Errorf("listing the module's credentials: %w", err)
	}
	more := len(rows) > size
	if more {
		rows = rows[:size]
	}
	list := make([]Credential, len(rows))
	for i, r := range rows {
		if list[i], err = credentialOf(agentiddb.GetCredentialRow(r)); err != nil {
			return nil, false, err
		}
	}
	return list, more, nil
}

// RevokeForModule revokes a credential of the module at once and for good,
// whatever the module's status. Whoever manages modules revokes one, a
// service account with the operator role included, since a revocation only
// restricts.
func (c *Credentials) RevokeForModule(ctx context.Context, caller auth.Principal, moduleID uuid.UUID, thumbprint string) (*Credential, error) {
	if err := c.mayManageModules(ctx, caller, "revoke"); err != nil {
		return nil, err
	}
	if _, err := moduleOf(ctx, agentiddb.New(c.db), moduleID); err != nil {
		return nil, err
	}
	h := holder{kind: "module", id: moduleID}
	err := c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := lockHolder(ctx, q, moduleID); err != nil {
			return err
		}
		old, err := activeCredential(ctx, q, h, thumbprint)
		if err != nil {
			return err
		}
		return c.revoke(ctx, tx, h, old.ID, thumbprint, "revoked", "", caller)
	})
	if err != nil {
		return nil, err
	}
	return c.get(ctx, h, thumbprint)
}

// RotateForModule registers a new public key in place of a credential of
// the module, and revokes the credential, as Rotate does for an agent. Only
// a person who manages modules rotates one, for a module that takes new
// credentials.
func (c *Credentials) RotateForModule(ctx context.Context, caller auth.Principal, moduleID uuid.UUID, thumbprint string, key KeyInput, expiresAt *time.Time) (*Credential, error) {
	if err := c.mayManageModules(ctx, caller, "rotate"); err != nil {
		return nil, err
	}
	if err := approvedModule(ctx, agentiddb.New(c.db), moduleID); err != nil {
		return nil, err
	}
	pub, expiry, err := c.newKey(key, expiresAt)
	if err != nil {
		return nil, err
	}
	h := holder{kind: "module", id: moduleID}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := lockHolder(ctx, q, moduleID); err != nil {
			return err
		}
		if err := approvedModule(ctx, q, moduleID); err != nil {
			return err
		}
		old, err := activeCredential(ctx, q, h, thumbprint)
		if err != nil {
			return err
		}
		if err := c.insert(ctx, tx, h, pub, old.Environment, expiry, caller, thumbprint); err != nil {
			return err
		}
		return c.revoke(ctx, tx, h, old.ID, thumbprint, "rotated", pub.Thumbprint, caller)
	})
	if err != nil {
		return nil, err
	}
	return c.get(ctx, h, pub.Thumbprint)
}

// Revoke revokes a credential of the agent at once and for good. Whoever
// manages the agent's credentials revokes one, a service account with the
// operator role included, since a revocation only restricts.
func (c *Credentials) Revoke(ctx context.Context, caller auth.Principal, agentID uuid.UUID, thumbprint string) (*Credential, error) {
	if _, err := c.mayManage(ctx, nil, caller, agentID, "revoke"); err != nil {
		return nil, err
	}
	h := holder{kind: "agent", id: agentID}
	err := c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := lockHolder(ctx, q, agentID); err != nil {
			return err
		}
		if _, err := c.mayManage(ctx, tx, caller, agentID, "revoke"); err != nil {
			return err
		}
		old, err := activeCredential(ctx, q, h, thumbprint)
		if err != nil {
			return err
		}
		return c.revoke(ctx, tx, h, old.ID, thumbprint, "revoked", "", caller)
	})
	if err != nil {
		return nil, err
	}
	return c.get(ctx, h, thumbprint)
}

// Rotate registers a new public key in place of a credential of the agent,
// and revokes the credential, in one change that the audit log links. The
// new credential keeps the old one's environment. Only a person who manages
// the agent's credentials rotates one, for an agent that takes new
// credentials.
func (c *Credentials) Rotate(ctx context.Context, caller auth.Principal, agentID uuid.UUID, thumbprint string, key KeyInput, expiresAt *time.Time) (*Credential, error) {
	state, err := c.mayManage(ctx, nil, caller, agentID, "rotate")
	if err != nil {
		return nil, err
	}
	if err := takesNew(state); err != nil {
		return nil, err
	}
	// The new credential takes the old one's environment, which the
	// transaction reads under the lock.
	pub, expiry, err := c.newKey(key, expiresAt)
	if err != nil {
		return nil, err
	}
	h := holder{kind: "agent", id: agentID}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := lockHolder(ctx, q, agentID); err != nil {
			return err
		}
		state, err := c.mayManage(ctx, tx, caller, agentID, "rotate")
		if err != nil {
			return err
		}
		if err := takesNew(state); err != nil {
			return err
		}
		old, err := activeCredential(ctx, q, h, thumbprint)
		if err != nil {
			return err
		}
		// One in, one out: a rotation leaves the count of active
		// credentials as it was, so it is never refused for reaching
		// maxActive.
		if err := c.insert(ctx, tx, h, pub, old.Environment, expiry, caller, thumbprint); err != nil {
			return err
		}
		return c.revoke(ctx, tx, h, old.ID, thumbprint, "rotated", pub.Thumbprint, caller)
	})
	if err != nil {
		return nil, err
	}
	return c.get(ctx, h, pub.Thumbprint)
}

// mayManage refuses a caller who may not act on the agent's credentials,
// in the order of the refusals of the inventory's writers, and returns the
// agent's lifecycle state, read without a lock: whoever may not see the
// agent finds none; a service account may only revoke; and the caller needs
// agent.credentials.manage for the agent, as one of its owners or not,
// within an API token's scopes and never in a break-glass session. It reads
// on the pool before a writer's transaction, when tx is nil, and on tx's
// connection inside it, so that a transaction that holds a connection and
// the holder's lock never asks the pool for a second one, which concurrent
// writers that each hold one could leave it waiting for. The Authorizer
// reads no database.
func (c *Credentials) mayManage(ctx context.Context, tx *db.Tx, caller auth.Principal, agentID uuid.UUID, verb string) (string, error) {
	q := agentiddb.New(c.db)
	if tx != nil {
		q = agentiddb.New(tx)
	}
	state, err := q.AgentLifecycle(ctx, agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", refuse(NotFound, "no agent has this ID")
	}
	if err != nil {
		return "", fmt.Errorf("reading the agent: %w", err)
	}
	// Whoever sees only active agents finds no other (the inventory's
	// visible).
	if !authz.Allows(caller.Roles, authz.PermissionInventoryView, authz.Relationship{IsActive: state == "active"}) {
		return "", refuse(NotFound, "no agent has this ID")
	}
	if caller.Kind == auth.ServiceAccount && verb != "revoke" {
		return "", refuse(Forbidden, "only a person may %s an agent's credentials: a service account may only revoke one", verb)
	}
	principal, err := uuid.Parse(caller.ID)
	if err != nil {
		return "", fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	var own bool
	if tx != nil {
		own, err = c.agents.IsOwnerIn(ctx, tx, agentID, principal)
	} else {
		own, err = c.agents.IsOwner(ctx, agentID, principal)
	}
	if err != nil {
		return "", err
	}
	rel := authz.Relationship{IsOwner: own, IsActive: state == "active"}
	if err := c.authorizer.Authorize(authz.ContextWithRelationship(ctx, rel), &caller, string(authz.PermissionAgentCredentialsManage)); err != nil {
		return "", refuse(Forbidden, "your roles do not permit this")
	}
	return state, nil
}

// mayManageModules refuses a caller who may not act on a module's
// credentials: whoever holds module.manage does, within an API token's
// scopes and never in a break-glass session, and a service account may only
// revoke one.
func (c *Credentials) mayManageModules(ctx context.Context, caller auth.Principal, verb string) error {
	if caller.Kind == auth.ServiceAccount && verb != "revoke" {
		return refuse(Forbidden, "only a person may %s a module's credentials: a service account may only revoke one", verb)
	}
	if err := c.authorizer.Authorize(ctx, &caller, string(authz.PermissionModuleManage)); err != nil {
		return refuse(Forbidden, "your roles do not permit this")
	}
	return nil
}

// takesNew refuses an agent in a lifecycle state that takes no new
// credential.
func takesNew(state string) error {
	if !slices.Contains(takesCredentials, state) {
		return refuse(Conflict, "a %s agent takes no new credential: it must be validated, ready, active or suspended", state)
	}
	return nil
}

// moduleOf reads the module's status and identity, without a lock, and
// refuses a module that does not exist.
func moduleOf(ctx context.Context, q *agentiddb.Queries, moduleID uuid.UUID) (agentiddb.ModuleStatusRow, error) {
	m, err := q.ModuleStatus(ctx, moduleID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return m, refuse(NotFound, "no module has this ID")
	case err != nil:
		return m, fmt.Errorf("reading the module: %w", err)
	}
	return m, nil
}

// approvedModule refuses a module that does not exist, that is not
// approved, or whose instances authenticate as the agent they run inside,
// and so never hold a credential of the module's.
func approvedModule(ctx context.Context, q *agentiddb.Queries, moduleID uuid.UUID) error {
	m, err := moduleOf(ctx, q, moduleID)
	switch {
	case err != nil:
		return err
	case m.Status != "approved":
		return refuse(Conflict, "a %s module takes no credential: it must be approved", m.Status)
	case m.Identity != "module":
		return refuse(Conflict, "the module's instances authenticate as the agent they run inside: it takes no credential of its own")
	}
	return nil
}

// checkEnvironment refuses an environment that a credential's tokens may
// not carry.
func checkEnvironment(environment string) error {
	if !slices.Contains(environments, environment) {
		return refuse(Invalid, "environment must be production or non_production")
	}
	return nil
}

// newKey reads and checks the public key of a new credential, and its
// expiry, which must be after now and is kept to the millisecond, as the
// audit log writes times.
func (c *Credentials) newKey(key KeyInput, expiresAt *time.Time) (PublicKey, *time.Time, error) {
	pub, err := parseKey(key)
	if err != nil {
		return PublicKey{}, nil, err
	}
	if expiresAt == nil {
		return pub, nil, nil
	}
	expiry := expiresAt.UTC().Truncate(time.Millisecond)
	if !expiry.After(c.clk.Now()) {
		return PublicKey{}, nil, refuse(Invalid, "expiresAt must be after now")
	}
	return pub, &expiry, nil
}

// lockHolder takes the holder's advisory lock, until tx ends.
func lockHolder(ctx context.Context, q *agentiddb.Queries, id uuid.UUID) error {
	h := fnv.New32a()
	_, _ = h.Write(id[:])
	key := int32(h.Sum32()) //nolint:gosec // G115: a hash, wrapped on purpose
	if err := q.LockHolderCredentials(ctx, agentiddb.LockHolderCredentialsParams{Class: credentialLockClass, Key: key}); err != nil {
		return fmt.Errorf("locking the credentials: %w", err)
	}
	return nil
}

// activeCredential returns the holder's credential with the thumbprint
// given, which must be active.
func activeCredential(ctx context.Context, q *agentiddb.Queries, h holder, thumbprint string) (*agentiddb.GetCredentialRow, error) {
	row, err := q.GetCredential(ctx, agentiddb.GetCredentialParams{HolderID: h.id, Thumbprint: thumbprint})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, refuse(NotFound, "the %s has no credential with this thumbprint", h.kind)
	case err != nil:
		return nil, fmt.Errorf("reading the credential: %w", err)
	case row.Status != "active":
		return nil, refuse(Conflict, "the credential is revoked already")
	}
	return &row, nil
}

// insert registers the key as a credential of the holder, under its lock,
// unless the holder has maxActive active credentials already, and records
// it. A rotation names the credential that it replaces, and never reaches
// the bound, since it revokes that one in the same change.
func (c *Credentials) insert(ctx context.Context, tx *db.Tx, h holder, pub PublicKey, environment string, expiresAt *time.Time, caller auth.Principal, replaces string) error {
	q := agentiddb.New(tx)
	if replaces == "" {
		n, err := q.CountActiveCredentials(ctx, h.id)
		if err != nil {
			return fmt.Errorf("counting the active credentials: %w", err)
		}
		if n >= maxActive {
			return refuse(Conflict, "the %s has %d active credentials, the most it may have: revoke one first", h.kind, maxActive)
		}
	}
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generating the credential's ID: %w", err)
	}
	jwk, err := json.Marshal(pub.JWK)
	if err != nil {
		return fmt.Errorf("encoding the public key: %w", err)
	}
	actor, err := uuid.Parse(caller.ID)
	if err != nil {
		return fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	params := agentiddb.InsertCredentialParams{
		ID: id, Thumbprint: pub.Thumbprint, PublicJwk: jwk, Algorithm: pub.Algorithm, Environment: environment,
		CreatedBy: actor, CreatedAt: c.clk.Now().UTC(), ExpiresAt: expiresAt,
	}
	if h.kind == "agent" {
		params.AgentID = &h.id
	} else {
		params.ModuleID = &h.id
	}
	if err := q.InsertCredential(ctx, params); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return refuse(Conflict, "this key is registered already, as a credential of this %s or another: register a new key", h.kind)
		}
		return fmt.Errorf("registering the credential: %w", err)
	}
	data := map[string]any{
		"holder":     map[string]any{"type": h.kind, "id": h.id.String()},
		"thumbprint": pub.Thumbprint, "algorithm": pub.Algorithm, "environment": environment, "actor": actorOf(caller),
	}
	if expiresAt != nil {
		data["expires_at"] = expiresAt.UTC().Format(logging.TimeFormat)
	}
	if replaces != "" {
		data["replaces"] = replaces
	}
	if err := c.writer.Record(ctx, tx, audit.Event{Type: "whitetower.credential.registered.v1", Subject: h.subject(), Data: data}); err != nil {
		return fmt.Errorf("recording the credential: %w", err)
	}
	return nil
}

// revoke revokes the holder's active credential, under its lock, for the
// reason given, and records it. A rotation names the credential that
// replaces it.
func (c *Credentials) revoke(ctx context.Context, tx *db.Tx, h holder, id uuid.UUID, thumbprint, reason, replacedBy string, caller auth.Principal) error {
	actor, err := uuid.Parse(caller.ID)
	if err != nil {
		return fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	n, err := agentiddb.New(tx).RevokeCredential(ctx, agentiddb.RevokeCredentialParams{
		RevokedAt: c.clk.Now().UTC(), RevokedBy: actor, Reason: reason, ID: id,
	})
	switch {
	case err != nil:
		return fmt.Errorf("revoking the credential: %w", err)
	case n == 0:
		// The holder's lock keeps every other writer out, so nothing
		// revoked it since it was read.
		return fmt.Errorf("revoking the credential %s: it was not active", thumbprint)
	}
	c.announce.revoked(tx)
	return recordRevoked(ctx, c.writer, tx, h, thumbprint, reason, replacedBy, actorOf(caller))
}

// recordRevoked records the revocation of a credential.
func recordRevoked(ctx context.Context, w *audit.Writer, tx *db.Tx, h holder, thumbprint, reason, replacedBy string, actor map[string]any) error {
	data := map[string]any{
		"holder":     map[string]any{"type": h.kind, "id": h.id.String()},
		"thumbprint": thumbprint, "reason": reason, "actor": actor,
	}
	if replacedBy != "" {
		data["replaced_by"] = replacedBy
	}
	if err := w.Record(ctx, tx, audit.Event{Type: "whitetower.credential.revoked.v1", Subject: h.subject(), Data: data}); err != nil {
		return fmt.Errorf("recording the revocation: %w", err)
	}
	return nil
}

// actorOf names the caller in an audit event, by pseudonymous ID: a person
// or a service account.
func actorOf(caller auth.Principal) map[string]any {
	if caller.Kind == auth.ServiceAccount {
		return map[string]any{"type": "service_account", "id": caller.ID}
	}
	return map[string]any{"type": "human", "id": caller.ID}
}

// get returns the holder's credential with the thumbprint given, as a
// change returns it once it has committed.
func (c *Credentials) get(ctx context.Context, h holder, thumbprint string) (*Credential, error) {
	row, err := agentiddb.New(c.db).GetCredential(ctx, agentiddb.GetCredentialParams{HolderID: h.id, Thumbprint: thumbprint})
	if err != nil {
		return nil, fmt.Errorf("reading the credential: %w", err)
	}
	cred, err := credentialOf(row)
	return &cred, err
}

// credentialOf is a row of the credentials as the API shows it.
func credentialOf(r agentiddb.GetCredentialRow) (Credential, error) {
	cred := Credential{
		ID: r.ID, Thumbprint: r.Thumbprint, Algorithm: r.Algorithm, Environment: r.Environment, Status: r.Status,
		CreatedAt: r.CreatedAt, CreatedBy: Actor{Type: r.CreatedByKind, ID: r.CreatedBy, DisplayName: r.CreatedByName},
		ExpiresAt: r.ExpiresAt, RevokedAt: r.RevokedAt, LastUsedAt: r.LastUsedAt,
	}
	if err := json.Unmarshal(r.PublicJwk, &cred.PublicJWK); err != nil {
		return Credential{}, fmt.Errorf("reading the credential's public key: %w", err)
	}
	if r.RevokedBy != nil && r.RevokedByKind != nil && r.RevokedByName != nil {
		cred.RevokedBy = &Actor{Type: *r.RevokedByKind, ID: *r.RevokedBy, DisplayName: *r.RevokedByName}
	}
	if r.RevocationReason != nil {
		cred.RevocationReason = *r.RevocationReason
	}
	return cred, nil
}
