// Package inventory is the registry of agents (plan P1-04): the agents, their
// owners and the use cases that justify them, and their lifecycle
// (docs/architecture/lifecycle.md). Every change commits with its audit event
// (AUD-01), and every change that enforcement points see takes a governance
// state version.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/inventory/inventorydb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// Options are what the inventory needs from the rest of the core.
type Options struct {
	// DB holds the inventory.
	DB *db.DB
	// Clock dates every change: the times that the lifecycle compares later
	// come from it, never from the database.
	Clock clock.Clock
	// Writer records the audit event of every change.
	Writer *audit.Writer
	// Authorizer decides what each caller may do on each agent.
	Authorizer auth.Authorizer
	// Versions numbers the changes of the governance state.
	Versions StateVersions
	// Policies tells whether an agent has an active agent-specific policy,
	// which activation needs.
	Policies AgentPolicies
	// SelectorHalts gives the active selector halts that an agent matches,
	// which every write of its governance state adds.
	SelectorHalts SelectorHalts
	// Tooling lists the candidates to disable that an agent's review shows.
	Tooling Tooling
	// HaltCoverage tells which agents a halt or a drill covered, which
	// coverage C3 needs.
	HaltCoverage HaltCoverage
	// Credentials revokes the credentials of an agent that retires (T14).
	Credentials Credentials
	// RoleMapping maps IdP groups to roles, as the authentication does: it
	// tells who holds the owner role, which owning an agent needs.
	RoleMapping map[string]string
}

// Inventory keeps the agents and the use cases that justify them.
type Inventory struct {
	db          *db.DB
	clk         clock.Clock
	writer      *audit.Writer
	authorizer  auth.Authorizer
	versions    StateVersions
	policies    AgentPolicies
	halts       SelectorHalts
	tooling     Tooling
	stoppable   HaltCoverage
	credentials Credentials
	roleMapping map[string]string
	// searches bounds the searches that run at once on this replica.
	searches *gate
	// exports bounds the exports that run at once on this replica.
	exports *gate
	// imports bounds the imports and dry runs that run at once on this
	// replica.
	imports *gate
	// importDeadline bounds each import; tests shorten it.
	importDeadline time.Duration
}

// New returns the inventory.
func New(opts Options) *Inventory {
	return &Inventory{
		db:          opts.DB,
		clk:         opts.Clock,
		writer:      opts.Writer,
		authorizer:  opts.Authorizer,
		versions:    opts.Versions,
		policies:    opts.Policies,
		halts:       opts.SelectorHalts,
		tooling:     opts.Tooling,
		stoppable:   opts.HaltCoverage,
		credentials: opts.Credentials,
		roleMapping: opts.RoleMapping,
		searches:    newGate(searchesAtOnce, searchesBusy),
		exports:     newGate(exportsAtOnce, searchesBusy),
		imports:     newGate(importsAtOnce, importsBusy),

		importDeadline: importDeadline,
	}
}

// RefusalKind says why the inventory refuses a request, so that each API
// maps it to its own codes.
type RefusalKind int

const (
	// Invalid is a request that is malformed or incomplete.
	Invalid RefusalKind = iota + 1
	// NotFound names a resource that does not exist, or that the caller may
	// not see.
	NotFound
	// Forbidden is a request that the caller may not make.
	Forbidden
	// Conflict is a request that the resource's state does not allow.
	Conflict
	// Stale is a change to a version of the resource that is no longer
	// current.
	Stale
	// Busy is a costly read that would run beside another of the caller's,
	// or beside as many as the replica runs at once: the caller retries in
	// a moment.
	Busy
	// TimedOut is a read that took longer than the inventory lets it run:
	// the caller narrows it, then retries.
	TimedOut
)

// Refusal is a request that the inventory refuses. Its detail tells the
// client why, and names nothing internal.
type Refusal struct {
	Kind   RefusalKind
	Detail string
}

func (r *Refusal) Error() string { return r.Detail }

func refuse(kind RefusalKind, format string, args ...any) *Refusal {
	return &Refusal{Kind: kind, Detail: fmt.Sprintf(format, args...)}
}

// Person is a principal as the inventory shows it: never more than its
// pseudonymous ID, its display name and whether it is active.
type Person struct {
	ID          uuid.UUID
	DisplayName string
	Status      string
}

// people returns the principals with the given IDs.
func people(ctx context.Context, q *inventorydb.Queries, ids []uuid.UUID) (map[uuid.UUID]Person, error) {
	rows, err := q.PrincipalRefs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("reading principals: %w", err)
	}
	found := make(map[uuid.UUID]Person, len(rows))
	for _, r := range rows {
		found[r.ID] = Person{ID: r.ID, DisplayName: r.DisplayName, Status: r.Status}
	}
	return found, nil
}

// authorize checks that the caller may use perm on a resource it relates to
// as rel. It goes through the Authorizer, which also applies the scopes of an
// API token and the limits of a break-glass session.
func (inv *Inventory) authorize(ctx context.Context, caller auth.Principal, perm authz.Permission, rel authz.Relationship) error {
	if err := inv.authorizer.Authorize(authz.ContextWithRelationship(ctx, rel), &caller, string(perm)); err != nil {
		return refuse(Forbidden, "your roles do not permit this")
	}
	return nil
}

// seesAll reports whether the caller may see every agent, not only the active
// ones (the user role sees only those).
func seesAll(caller auth.Principal) bool {
	return authz.Allows(caller.Roles, authz.PermissionInventoryView, authz.Relationship{})
}

// visible refuses an agent in the lifecycle state given to a caller who may
// not see it, as notFound refuses a missing resource that what names: whoever
// sees only active agents finds no other, and no refusal of a read or a
// change tells them that it exists.
func visible(caller auth.Principal, state, what string) error {
	if !seesAll(caller) && state != "active" {
		return refuse(NotFound, "no %s has this ID", what)
	}
	return nil
}

// actorType is the kind of actor that the caller is, in the audit log and in
// the lifecycle's history.
func actorType(caller auth.Principal) string {
	switch {
	case caller.IsBreakglass:
		return "breakglass"
	case caller.Kind == auth.ServiceAccount:
		return "service_account"
	default:
		return "human"
	}
}

// actorOf names the caller in an audit event, by pseudonymous ID.
func actorOf(caller auth.Principal) map[string]any {
	return map[string]any{"type": actorType(caller), "id": caller.ID}
}

// setting decodes the value of a setting (domain model, section 5) into v.
func setting(ctx context.Context, q *inventorydb.Queries, key string, v any) error {
	raw, err := q.GetSetting(ctx, key)
	if err != nil {
		return fmt.Errorf("reading the setting %s: %w", key, err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("decoding the setting %s: %w", key, err)
	}
	return nil
}

// DataCategories returns the categories of data that agents and use cases may
// name: the setting inventory.data_categories, which administrators edit.
func (inv *Inventory) DataCategories(ctx context.Context) ([]string, error) {
	var categories []string
	if err := setting(ctx, inventorydb.New(inv.db), "inventory.data_categories", &categories); err != nil {
		return nil, err
	}
	return categories, nil
}

// checkCategories refuses data categories that the setting does not hold.
func checkCategories(ctx context.Context, q *inventorydb.Queries, categories []string) error {
	var known []string
	if err := setting(ctx, q, "inventory.data_categories", &known); err != nil {
		return err
	}
	for _, c := range categories {
		if !contains(known, c) {
			return refuse(Invalid, "%q is not a data category of the setting inventory.data_categories", c)
		}
	}
	return nil
}

// notFound turns a missing row into a refusal, and wraps any other error.
func notFound(err error, what string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse(NotFound, "no %s has this ID", what)
	}
	return fmt.Errorf("reading the %s: %w", what, err)
}
