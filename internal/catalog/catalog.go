// Package catalog is the organization's catalog of the MCP servers, tools
// and models that governed agents have (plan P1-16; RFC-0002): its entries,
// with their keys and references, the definitions of tools and the digests of
// models, and what reports of enforcement points bring to it. Reports only
// inform: a report never approves, enables or unblocks anything, and never
// changes a pinned definition or digest (CORE-10). What they bring is
// untrusted text, bounded where it enters, stored for those who may view the
// catalog, and never copied into an audit event or a log in clear.
package catalog

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/ratelimit"
)

// Options are what the catalog needs from the rest of the core.
type Options struct {
	// DB holds the catalog.
	DB *db.DB
	// Clock dates what reports bring, and what people decide: the times
	// compared later come from it, never from the database.
	Clock clock.Clock
	// Writer records the audit event of every change.
	Writer *audit.Writer
	// Policies tells which declared arguments active policy versions read,
	// which an approval must keep.
	Policies Policies
	// Authorizer decides who may approve and decline entries, and who may
	// request, decide, disable and declare an agent's tooling, as the public
	// API does: it also applies an API token's scopes and the limits of a
	// break-glass session.
	Authorizer auth.Authorizer
	// Agents tells who owns an agent and who has a part in it.
	Agents Agents
	// Logger receives what the catalog tells operators, such as a report
	// that an enforcement point did not redact as EP-14 says. It never
	// receives reported text. Nil discards what the catalog logs.
	Logger *slog.Logger
	// ReportLimiter limits each instance's reports about one agent, and
	// DefinitionLimiter each instance's calls of ReportDefinitions; nil
	// takes the limits of RecordReport and RecordDefinitions, which the
	// tests loosen.
	ReportLimiter, DefinitionLimiter *ratelimit.Limiter
}

// Agents is what the catalog reads of the inventory's agents (plan P1-04),
// which implements it, so that the catalog checks ownership and separation
// of duties with the inventory's rules rather than a copy of them.
type Agents interface {
	// IsOwner reports whether the principal is the agent's primary owner or
	// one of its delegates: the own scope of the permission matrix.
	IsOwner(ctx context.Context, agentID, principalID uuid.UUID) (bool, error)
	// IsParty reports whether the principal is or ever was the agent's
	// primary owner or one of its delegates, or created the agent or its use
	// case: whom separation of duties keeps from deciding on the agent.
	IsParty(ctx context.Context, agentID, principalID uuid.UUID) (bool, error)
	// Coverage returns the agent's coverage level now (INV-08), C0 to C3,
	// read in a transaction of its own.
	Coverage(ctx context.Context, agentID uuid.UUID) (string, error)
}

// Catalog keeps the MCP servers, tools and models of the organization.
type Catalog struct {
	db         *db.DB
	clk        clock.Clock
	writer     *audit.Writer
	policies   Policies
	authorizer auth.Authorizer
	agents     Agents
	logger     *slog.Logger
	// reports and definitions limit, on this replica, how often each
	// instance reports and sends definitions.
	reports, definitions *ratelimit.Limiter
}

// New returns the catalog.
func New(opts Options) *Catalog {
	if opts.ReportLimiter == nil {
		opts.ReportLimiter = ratelimit.New(reportsPerSecond, reportBurst)
	}
	if opts.DefinitionLimiter == nil {
		opts.DefinitionLimiter = ratelimit.New(definitionCallsPerSecond, definitionBurst)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Catalog{
		db: opts.DB, clk: opts.Clock, writer: opts.Writer, policies: opts.Policies, authorizer: opts.Authorizer,
		agents: opts.Agents, logger: opts.Logger, reports: opts.ReportLimiter, definitions: opts.DefinitionLimiter,
	}
}

// RefusalKind says why the catalog refuses a request, so that each API maps
// it to its own codes.
type RefusalKind int

const (
	// Invalid is a request or a report that is malformed, or over a limit.
	Invalid RefusalKind = iota + 1
	// NotFound names an entry or a definition that does not exist.
	NotFound
	// Forbidden is a request that the caller may not make, such as a report
	// about an agent outside the reporting instance's scope.
	Forbidden
	// Conflict is a request that the entry's state does not allow, such as
	// the approval of a tool whose server is not approved.
	Conflict
	// Stale is a change of an entry that is no longer at the version the
	// caller read.
	Stale
	// Exhausted is a call beyond its rate limit, which the caller may make
	// again after its retry delay (contracts, sections 4.6 and 4.7).
	Exhausted
)

// Refusal is a request that the catalog refuses. Its detail tells the caller
// why, names nothing internal, and quotes no reported text.
type Refusal struct {
	Kind   RefusalKind
	Detail string
	// RetryAfter is how long an Exhausted caller waits before it calls
	// again.
	RetryAfter time.Duration
}

func (r *Refusal) Error() string { return r.Detail }

func refuse(kind RefusalKind, format string, args ...any) *Refusal {
	return &Refusal{Kind: kind, Detail: fmt.Sprintf(format, args...)}
}
