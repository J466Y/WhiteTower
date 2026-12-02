package catalog

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// The review of the catalog (plan P1-16, step 2; RFC-0002, sections 5 and
// 7.1). Only a person of the advisory committee approves or declines. An
// approval pins exactly what the reviewer names: the definition they saw in
// full, which a report brought and the core stores, or the digest a runtime
// reported. A decline only denies: an entry stays discovered, and what was
// declined leaves the queue of what waits for review, until a report brings a
// new definition or digest; it can still be approved later. Nothing is ever
// approved implicitly. Each decision reads what it decides on without a lock
// and refuses what it can before it takes one, so that a refused request
// takes none, then locks its rows and checks again what can have changed (the
// design of the halt path, section 2).

// maxReason bounds a decline's reason, in characters, as the public API does.
const maxReason = 1000

// ToolApproval is a reviewer's approval of a tool: the definition they saw in
// full, which the approval pins, none for a built-in tool; the tool's
// classification; and the arguments policies may see.
type ToolApproval struct {
	// Tool is the tool, in an approval of its server.
	Tool           uuid.UUID
	Definition     string
	Classification Classification
	Arguments      []Argument
}

// Declined counts what a decline of everything an agent brought declined.
type Declined struct {
	Servers, Tools, Models int
	Definitions, Digests   int
}

// ApproveServer approves a discovered MCP server for the whole organization,
// if it is still at the version the caller read, and with it the tools of the
// server that the request names, each as ApproveTool would: the whole request
// is refused if one of them is. Approving never enables anything for an
// agent (CAT-03).
func (c *Catalog) ApproveServer(ctx context.Context, caller auth.Principal, id uuid.UUID, version int64, tools []ToolApproval) (*Server, error) {
	actor, err := c.reviewer(ctx, caller)
	if err != nil {
		return nil, err
	}
	if len(tools) > MaxReportTools {
		return nil, refuse(Invalid, "tools: at most %d", MaxReportTools)
	}
	ids := make([]uuid.UUID, len(tools))
	for i, t := range tools {
		at := fmt.Sprintf("tools[%d]", i)
		if err := t.validate(at); err != nil {
			return nil, err
		}
		if slices.Contains(ids[:i], t.Tool) {
			return nil, refuse(Invalid, "%s: names a tool that the request names already", at)
		}
		ids[i] = t.Tool
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		s, err := q.ServerForReview(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(NotFound, "no server has this ID")
		}
		if err != nil {
			return fmt.Errorf("reading the server: %w", err)
		}
		if err := serverApprovable(s, version); err != nil {
			return err
		}
		r := &approval{c: c, tx: tx, q: q, server: &s}
		if err := r.read(ctx, tools, q.ToolsForReview); err != nil {
			return err
		}
		if s, err = q.LockServerForReview(ctx, id); err != nil {
			return fmt.Errorf("locking the server: %w", err)
		}
		if err := serverApprovable(s, version); err != nil {
			return err
		}
		if err := r.read(ctx, tools, q.LockToolsForReview); err != nil {
			return err
		}
		now := c.clk.Now().UTC()
		if err := q.ApproveServer(ctx, catalogdb.ApproveServerParams{ApprovedBy: actor, ApprovedAt: now, ID: id}); err != nil {
			return fmt.Errorf("approving the server: %w", err)
		}
		entries := []reviewEntry{{Type: "server", Key: s.Key, ReferenceSHA256: sha256Hex(s.Reference)}}
		approved, err := r.write(ctx, actor, now)
		if err != nil {
			return err
		}
		if err := r.settle(ctx, now); err != nil {
			return err
		}
		return c.recordReview(ctx, tx, "whitetower.catalog.approved.v1", map[string]any{"actor": actorOf(caller)}, append(entries, approved...))
	})
	if err != nil {
		return nil, err
	}
	return c.GetServer(ctx, id)
}

// ApproveTool approves a discovered tool, or one of the definitions of an
// approved tool, if the tool is still at the version the caller read. It pins
// the definition the approval names, one that a report brought for the tool
// and that the core stores, whose name is the tool's; a built-in tool has
// none, and a tool of any other kind is never approved without one (contracts,
// section 7.7). A tool of an MCP server is approved only once its server is.
// For an approved tool, an approval that names its pinned definition changes
// only its classification and declared arguments. Approving never enables
// anything for an agent (CAT-03).
func (c *Catalog) ApproveTool(ctx context.Context, caller auth.Principal, id uuid.UUID, version int64, a ToolApproval) (*Tool, error) {
	actor, err := c.reviewer(ctx, caller)
	if err != nil {
		return nil, err
	}
	a.Tool = id
	if err := a.validate("approval"); err != nil {
		return nil, err
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		r := &approval{c: c, tx: tx, q: q, version: &version}
		if err := r.read(ctx, []ToolApproval{a}, q.ToolsForReview); err != nil {
			return err
		}
		if err := r.read(ctx, []ToolApproval{a}, q.LockToolsForReview); err != nil {
			return err
		}
		now := c.clk.Now().UTC()
		approved, err := r.write(ctx, actor, now)
		if err != nil {
			return err
		}
		if err := r.settle(ctx, now); err != nil {
			return err
		}
		return c.recordReview(ctx, tx, "whitetower.catalog.approved.v1", map[string]any{"actor": actorOf(caller)}, approved)
	})
	if err != nil {
		return nil, err
	}
	return c.GetTool(ctx, id)
}

// ApproveModel approves a discovered model, or one of the digests of an
// approved model, if the model is still at the version the caller read. It
// pins the digest the request names, which must be one that the model's
// runtime reported; a model whose runtime reported none is approved without
// one. Approving never enables anything for an agent (CAT-03).
func (c *Catalog) ApproveModel(ctx context.Context, caller auth.Principal, id uuid.UUID, version int64, digest string) (*Model, error) {
	actor, err := c.reviewer(ctx, caller)
	if err != nil {
		return nil, err
	}
	if err := checkText("digest", digest, maxShort, false, true); err != nil {
		return nil, err
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		models, err := q.ModelsForReview(ctx, []uuid.UUID{id})
		if err != nil {
			return fmt.Errorf("reading the model: %w", err)
		}
		if len(models) == 0 {
			return refuse(NotFound, "no model has this ID")
		}
		if err := modelApprovable(ctx, q, models[0], version, digest); err != nil {
			return err
		}
		m, err := q.LockModelForReview(ctx, id)
		if err != nil {
			return fmt.Errorf("locking the model: %w", err)
		}
		// A runtime may have reported a digest since the model was read.
		if err := modelApprovable(ctx, q, m, version, digest); err != nil {
			return err
		}
		now := c.clk.Now().UTC()
		if err := q.ApproveModel(ctx, catalogdb.ApproveModelParams{Digest: nonEmpty(digest), ApprovedBy: actor, ApprovedAt: now, ID: id}); err != nil {
			return fmt.Errorf("approving the model: %w", err)
		}
		if digest != "" {
			if err := q.MarkDigestApproved(ctx, catalogdb.MarkDigestApprovedParams{ApprovedBy: actor, ApprovedAt: now, ModelID: id, Digest: digest}); err != nil {
				return fmt.Errorf("recording the digest's approval: %w", err)
			}
		}
		if err := (reviewItems{id: subjectModel}).settle(ctx, q, now); err != nil {
			return err
		}
		ref, err := modelReference(m)
		if err != nil {
			return err
		}
		entry := reviewEntry{Type: "model", Key: m.Key, ReferenceSHA256: sha256Hex(ref), Digest: digest}
		return c.recordReview(ctx, tx, "whitetower.catalog.approved.v1", map[string]any{"actor": actorOf(caller)}, []reviewEntry{entry})
	})
	if err != nil {
		return nil, err
	}
	return c.GetModel(ctx, id)
}

// DeclineServer declines a discovered MCP server that waits for review, if it
// is still at the version the caller read. It stays discovered, so its tools
// stay denied, and it can still be approved later.
func (c *Catalog) DeclineServer(ctx context.Context, caller auth.Principal, id uuid.UUID, version int64, reason string) (*Server, error) {
	d, err := c.newDecline(ctx, caller, reason)
	if err != nil {
		return nil, err
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		s, err := q.ServerForReview(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(NotFound, "no server has this ID")
		}
		if err != nil {
			return fmt.Errorf("reading the server: %w", err)
		}
		if err := serverDeclinable(s, version); err != nil {
			return err
		}
		if s, err = q.LockServerForReview(ctx, id); err != nil {
			return fmt.Errorf("locking the server: %w", err)
		}
		if err := serverDeclinable(s, version); err != nil {
			return err
		}
		if err := d.servers(ctx, q, &id, nil); err != nil {
			return err
		}
		return d.record(ctx, tx, nil)
	})
	if err != nil {
		return nil, err
	}
	return c.GetServer(ctx, id)
}

// DeclineTool declines, if the tool is still at the version the caller read,
// the definition given, which must wait for review, or, without one, a
// discovered tool and every definition of it that waits for review. An
// approved tool keeps its pinned definition, and is never declined itself.
func (c *Catalog) DeclineTool(ctx context.Context, caller auth.Principal, id uuid.UUID, version int64, definition, reason string) (*Tool, error) {
	d, err := c.newDecline(ctx, caller, reason)
	if err != nil {
		return nil, err
	}
	var hash []byte
	if definition != "" {
		if !isSHA256(definition) {
			return nil, refuse(Invalid, "a definition hash is a lowercase hexadecimal SHA-256")
		}
		if hash, err = hex.DecodeString(definition); err != nil {
			return nil, fmt.Errorf("decoding a definition hash: %w", err)
		}
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		for _, read := range []func(context.Context, []uuid.UUID) ([]catalogdb.WhitetowerCatalogTool, error){q.ToolsForReview, q.LockToolsForReview} {
			tools, err := read(ctx, []uuid.UUID{id})
			if err != nil {
				return fmt.Errorf("reading the tool: %w", err)
			}
			if len(tools) == 0 {
				return refuse(NotFound, "no tool has this ID")
			}
			if err := toolDeclinable(ctx, q, tools[0], version, definition); err != nil {
				return err
			}
		}
		if definition == "" {
			if err := d.tools(ctx, q, &id, nil); err != nil {
				return err
			}
		}
		if err := d.definitions(ctx, q, &id, hash, nil); err != nil {
			return err
		}
		return d.record(ctx, tx, nil)
	})
	if err != nil {
		return nil, err
	}
	return c.GetTool(ctx, id)
}

// DeclineModel declines, if the model is still at the version the caller
// read, the digest given, which must wait for review, or, without one, a
// discovered model and every digest of it that waits for review. An approved
// model keeps its pinned digest, and is never declined itself.
func (c *Catalog) DeclineModel(ctx context.Context, caller auth.Principal, id uuid.UUID, version int64, digest, reason string) (*Model, error) {
	d, err := c.newDecline(ctx, caller, reason)
	if err != nil {
		return nil, err
	}
	if err := checkText("digest", digest, maxShort, false, true); err != nil {
		return nil, err
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		models, err := q.ModelsForReview(ctx, []uuid.UUID{id})
		if err != nil {
			return fmt.Errorf("reading the model: %w", err)
		}
		if len(models) == 0 {
			return refuse(NotFound, "no model has this ID")
		}
		if err := modelDeclinable(ctx, q, models[0], version, digest); err != nil {
			return err
		}
		m, err := q.LockModelForReview(ctx, id)
		if err != nil {
			return fmt.Errorf("locking the model: %w", err)
		}
		if err := modelDeclinable(ctx, q, m, version, digest); err != nil {
			return err
		}
		if digest == "" {
			if err := d.models(ctx, q, &id, nil); err != nil {
				return err
			}
		}
		if err := d.digests(ctx, q, &id, nonEmpty(digest), nil); err != nil {
			return err
		}
		return d.record(ctx, tx, nil)
	})
	if err != nil {
		return nil, err
	}
	return c.GetModel(ctx, id)
}

// DeclinePendingFrom declines at once every entry, definition and digest that
// the agent's reports brought and that still waits for review: the answer to
// an agent that floods the queue (threat model, T-74). What it declines stays
// denied, and approved entries keep what they pinned.
func (c *Catalog) DeclinePendingFrom(ctx context.Context, caller auth.Principal, agent uuid.UUID, reason string) (Declined, error) {
	d, err := c.newDecline(ctx, caller, reason)
	if err != nil {
		return Declined{}, err
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		// In the order in which every writer of the catalog locks its rows:
		// servers, tools and their definitions, then models and their
		// digests.
		for _, step := range []func() error{
			func() error { return d.servers(ctx, q, nil, &agent) },
			func() error { return d.tools(ctx, q, nil, &agent) },
			func() error { return d.definitions(ctx, q, nil, nil, &agent) },
			func() error { return d.models(ctx, q, nil, &agent) },
			func() error { return d.digests(ctx, q, nil, nil, &agent) },
		} {
			if err := step(); err != nil {
				return err
			}
		}
		return d.record(ctx, tx, &agent)
	})
	if err != nil {
		return Declined{}, err
	}
	return d.count, nil
}

// reviewer returns the ID of the caller, who must be a person whom the
// Authorizer lets approve and decline entries of the catalog, and view them:
// the advisory committee (RFC-0002, section 10), within an API token's scopes,
// and never in a break-glass session (HUM-06). The public API checks the same
// before it calls the catalog; this check holds wherever else the catalog is
// called, and the database refuses a decision by anyone but a person.
func (c *Catalog) reviewer(ctx context.Context, caller auth.Principal) (uuid.UUID, error) {
	if caller.Kind != auth.Human {
		return uuid.Nil, refuse(Forbidden, "only a person approves or declines")
	}
	for _, perm := range []authz.Permission{authz.PermissionCatalogEntryApprove, authz.PermissionCatalogView} {
		if err := c.authorizer.Authorize(ctx, &caller, string(perm)); err != nil {
			return uuid.Nil, refuse(Forbidden, "your roles do not permit this")
		}
	}
	id, err := uuid.Parse(caller.ID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	return id, nil
}

// actorOf is the reviewer as an event's actor, by pseudonymous ID (NFR-20).
func actorOf(caller auth.Principal) map[string]any {
	return map[string]any{"type": "human", "id": caller.ID}
}

// validate refuses an approval of a tool that is malformed, before anything
// is read.
func (a *ToolApproval) validate(at string) error {
	if a.Definition != "" && !isSHA256(a.Definition) {
		return refuse(Invalid, "%s.definition: not a lowercase hexadecimal SHA-256", at)
	}
	return checkArguments(at, a.Arguments)
}

// mergedEntry refuses a decision or a request on an entry that a change of
// the deployment's redaction rules merged into another (CORE-11): the merged
// entry stays as history, and is never approved, declined or enabled.
func mergedEntry(what string) error {
	return refuse(Conflict, "the %s was merged into another entry when the deployment's redaction rules changed: decide on that entry", what)
}

// serverApprovable refuses an approval of a server that is merged, that is
// not at the version read, or that is approved already.
func serverApprovable(s catalogdb.WhitetowerCatalogServer, version int64) error {
	switch {
	case s.MergedInto != nil:
		return mergedEntry("server")
	case s.Version != version:
		return refuse(Stale, "the server changed since you read it: read it again, then retry")
	case s.Status == "approved":
		return refuse(Conflict, "the server is approved already: approve its tools one by one")
	}
	return nil
}

// serverDeclinable refuses a decline of a server that is merged, that is not
// at the version read, or that does not wait for review.
func serverDeclinable(s catalogdb.WhitetowerCatalogServer, version int64) error {
	switch {
	case s.MergedInto != nil:
		return mergedEntry("server")
	case s.Version != version:
		return refuse(Stale, "the server changed since you read it: read it again, then retry")
	case s.Status == "approved":
		return refuse(Conflict, "an approved server is never declined: a block or disables restrict it at once")
	case s.DeclinedAt != nil:
		return refuse(Conflict, "the server was declined already, and no longer waits for review")
	}
	return nil
}

// toolDeclinable refuses a decline of a tool that is merged or not at the
// version read, of a definition that does not wait for review, and, without a
// definition, of an approved tool or of one of which nothing waits for
// review.
func toolDeclinable(ctx context.Context, q *catalogdb.Queries, t catalogdb.WhitetowerCatalogTool, version int64, definition string) error {
	if t.MergedInto != nil {
		return mergedEntry("tool")
	}
	if t.Version != version {
		return refuse(Stale, "the tool changed since you read it: read it again, then retry")
	}
	defs, err := q.DefinitionsForReview(ctx, []uuid.UUID{t.ID})
	if err != nil {
		return fmt.Errorf("reading the tool's definitions: %w", err)
	}
	waits := func(d catalogdb.DefinitionsForReviewRow) bool {
		return !d.Approved && !d.Declined && !slices.Equal(d.DefinitionSha256, t.DefinitionSha256) &&
			(definition == "" || hex.EncodeToString(d.DefinitionSha256) == definition)
	}
	switch {
	case definition != "" && !slices.ContainsFunc(defs, waits):
		return refuse(Conflict, "the definition does not wait for review of this tool")
	case definition != "":
		return nil
	case t.Status == "approved":
		return refuse(Conflict, "an approved tool is never declined: decline the definition that waits, or block or disable the tool")
	case t.DeclinedAt != nil && !slices.ContainsFunc(defs, waits):
		return refuse(Conflict, "nothing of the tool waits for review")
	}
	return nil
}

// modelApprovable refuses an approval of a model that is merged or not at the
// version read; of a digest that the model's runtime never reported, or that
// it pins already; and without a digest, of an approved model, or of one
// whose runtime reported one.
func modelApprovable(ctx context.Context, q *catalogdb.Queries, m catalogdb.WhitetowerCatalogModel, version int64, digest string) error {
	if m.MergedInto != nil {
		return mergedEntry("model")
	}
	if m.Version != version {
		return refuse(Stale, "the model changed since you read it: read it again, then retry")
	}
	digests, err := q.DigestsForReview(ctx, m.ID)
	if err != nil {
		return fmt.Errorf("reading the model's digests: %w", err)
	}
	reported := slices.ContainsFunc(digests, func(d catalogdb.DigestsForReviewRow) bool { return d.Digest == digest })
	switch {
	case digest == "" && m.Status == "approved":
		return refuse(Conflict, "the model is approved already: name the digest to approve")
	case digest == "" && len(digests) > 0:
		return refuse(Conflict, "the model's runtime reported a digest of its weights: name the one you approve")
	case digest != "" && !reported:
		return refuse(Conflict, "no runtime reported this digest for this model")
	case digest != "" && value(m.Digest) == digest:
		return refuse(Conflict, "the model pins this digest already")
	}
	return nil
}

// modelDeclinable refuses a decline of a model that is merged or not at the
// version read, of a digest that does not wait for review, and, without a
// digest, of an approved model or of one of which nothing waits for review.
func modelDeclinable(ctx context.Context, q *catalogdb.Queries, m catalogdb.WhitetowerCatalogModel, version int64, digest string) error {
	if m.MergedInto != nil {
		return mergedEntry("model")
	}
	if m.Version != version {
		return refuse(Stale, "the model changed since you read it: read it again, then retry")
	}
	digests, err := q.DigestsForReview(ctx, m.ID)
	if err != nil {
		return fmt.Errorf("reading the model's digests: %w", err)
	}
	waits := func(d catalogdb.DigestsForReviewRow) bool {
		return !d.Approved && !d.Declined && d.Digest != value(m.Digest) && (digest == "" || d.Digest == digest)
	}
	switch {
	case digest != "" && !slices.ContainsFunc(digests, waits):
		return refuse(Conflict, "the digest does not wait for review of this model")
	case digest != "":
		return nil
	case m.Status == "approved":
		return refuse(Conflict, "an approved model is never declined: decline the digest that waits, or block or disable the model")
	case m.DeclinedAt != nil && !slices.ContainsFunc(digests, waits):
		return refuse(Conflict, "nothing of the model waits for review")
	}
	return nil
}

// approval is the approval of tools in one transaction: what it read of them
// and checked.
type approval struct {
	c  *Catalog
	tx *db.Tx
	q  *catalogdb.Queries
	// server is the server being approved with its tools, nil when a tool
	// is approved alone.
	server *catalogdb.WhitetowerCatalogServer
	// version is the version that the caller read of a tool approved alone.
	version *int64
	tools   []*toolReview
}

// toolReview is a tool being approved, and what its approval reads.
type toolReview struct {
	approval   ToolApproval
	row        catalogdb.WhitetowerCatalogTool
	serverRef  string
	definition *definition // nil for a built-in tool
	declared   []Argument
}

// read reads the tools being approved, through read, which locks them or not,
// and checks each approval, as ApproveTool says. It refuses the request as a
// whole if one of them is refused. Called again under the lock, it reads them
// again, but not their definitions, which never change.
func (r *approval) read(ctx context.Context, approvals []ToolApproval, read func(context.Context, []uuid.UUID) ([]catalogdb.WhitetowerCatalogTool, error)) error {
	if len(approvals) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(approvals))
	for i, a := range approvals {
		ids[i] = a.Tool
	}
	rows, err := read(ctx, ids)
	if err != nil {
		return fmt.Errorf("reading the tools: %w", err)
	}
	byID := make(map[uuid.UUID]catalogdb.WhitetowerCatalogTool, len(rows))
	var servers []uuid.UUID
	for _, row := range rows {
		byID[row.ID] = row
		if row.ServerID != nil {
			servers = append(servers, *row.ServerID)
		}
	}
	defs, err := r.q.DefinitionsForReview(ctx, ids)
	if err != nil {
		return fmt.Errorf("reading the tools' definitions: %w", err)
	}
	reported := map[uuid.UUID][]catalogdb.DefinitionsForReviewRow{}
	for _, d := range defs {
		reported[d.ToolID] = append(reported[d.ToolID], d)
	}
	args, err := r.q.ToolArguments(ctx, ids)
	if err != nil {
		return fmt.Errorf("reading the tools' arguments: %w", err)
	}
	declared := map[uuid.UUID][]Argument{}
	for _, a := range args {
		declared[a.ToolID] = append(declared[a.ToolID], Argument{Path: a.Path, Transform: value(a.Transform), Type: a.Type})
	}
	refs, err := r.q.ServerReferences(ctx, servers)
	if err != nil {
		return fmt.Errorf("reading the tools' servers: %w", err)
	}
	references := map[uuid.UUID]string{}
	for _, ref := range refs {
		references[ref.ID] = ref.Reference
	}
	first := r.tools == nil
	for i, a := range approvals {
		at := fmt.Sprintf("tools[%d]", i)
		if r.server == nil {
			at = "approval"
		}
		row, ok := byID[a.Tool]
		switch {
		case !ok && r.server == nil:
			return refuse(NotFound, "no tool has this ID")
		case !ok || r.server != nil && (row.ServerID == nil || *row.ServerID != r.server.ID):
			return refuse(Invalid, "%s: not a tool of this server", at)
		case r.version != nil && row.Version != *r.version:
			return refuse(Stale, "the tool changed since you read it: read it again, then retry")
		}
		if first {
			r.tools = append(r.tools, &toolReview{approval: a})
		}
		t := r.tools[i]
		t.row, t.declared = row, declared[row.ID]
		if row.ServerID != nil {
			t.serverRef = references[*row.ServerID]
		}
		if err := r.check(ctx, at, t, reported[row.ID]); err != nil {
			return err
		}
	}
	return nil
}

// check refuses an approval of a tool that its state, and the definitions
// that reports brought for it, do not allow, as ApproveTool says; reads the
// definition it pins, the first time; and checks its declarations.
func (r *approval) check(ctx context.Context, at string, t *toolReview, reported []catalogdb.DefinitionsForReviewRow) error {
	a, row := t.approval, t.row
	i := slices.IndexFunc(reported, func(d catalogdb.DefinitionsForReviewRow) bool {
		return hex.EncodeToString(d.DefinitionSha256) == a.Definition
	})
	switch {
	case row.MergedInto != nil:
		return mergedEntry("tool")
	case row.Kind == "builtin" && a.Definition != "":
		return refuse(Invalid, "%s.definition: a built-in tool has no definition", at)
	case row.Kind == "builtin" && len(a.Arguments) > 0:
		return refuse(Invalid, "%s.arguments: a built-in tool has no input schema to take the types of arguments from", at)
	case row.Kind == "builtin":
	case len(reported) == 0:
		return refuse(Conflict, "%s: no report brought a definition hash of this tool, and a tool without one is never approved", at)
	case a.Definition == "":
		return refuse(Invalid, "%s.definition: name the definition you saw in full, which the approval pins", at)
	case i < 0:
		return refuse(Conflict, "%s.definition: no report brought this definition for this tool", at)
	case !reported[i].Stored:
		return refuse(Conflict, "%s.definition: the core does not store this definition yet: an enforcement point sends it when the core asks", at)
	}
	if row.ServerID != nil && r.server == nil {
		s, err := r.q.ServerForReview(ctx, *row.ServerID)
		if err != nil {
			return fmt.Errorf("reading the tool's server: %w", err)
		}
		if s.MergedInto != nil {
			return mergedEntry("tool's server")
		}
		if s.Status != "approved" {
			return refuse(Conflict, "%s: a tool of an MCP server is approved only once its server is", at)
		}
	}
	if row.Kind != "builtin" && t.definition == nil {
		if err := r.readDefinition(ctx, at, t); err != nil {
			return err
		}
	}
	return r.checkDeclarations(ctx, at, t)
}

// readDefinition reads the definition that an approval pins, and refuses one
// that is not a tool's definition, or that names another tool: a reviewer
// approves the definition of the tool they approve.
func (r *approval) readDefinition(ctx context.Context, at string, t *toolReview) error {
	canonical, err := r.c.definition(ctx, r.q, t.approval.Definition)
	if err != nil {
		return err
	}
	d, ok := parseDefinition(canonical)
	switch {
	case !ok:
		return refuse(Conflict, "%s.definition: not the definition of a tool", at)
	case d.name != t.row.Name:
		return refuse(Conflict, "%s.definition: the definition of a tool of another name", at)
	}
	t.definition = &d
	return nil
}

// checkDeclarations refuses declarations that the tool's input schema does
// not give their types, and changes that active policy versions forbid: a
// declaration that one reads is never withdrawn, and the type of one that an
// active usage rule uses never changes. A declaration that the tool has
// already, unchanged, and that an active policy version reads, is kept
// whatever the new definition says: a value that does not fit it then denies
// the call (RFC-0002, section 7.5; EP-19).
func (r *approval) checkDeclarations(ctx context.Context, at string, t *toolReview) error {
	var inUse []ArgumentUse
	if len(t.declared) > 0 {
		var err error
		if inUse, err = r.c.policies.ArgumentsInUse(ctx, r.tx, t.row.Key, t.row.AgentID); err != nil {
			return fmt.Errorf("reading the arguments that policies read: %w", err)
		}
	}
	for _, use := range inUse {
		old := slices.IndexFunc(t.declared, func(a Argument) bool { return a.Name() == use.Name })
		i := slices.IndexFunc(t.approval.Arguments, func(a Argument) bool { return a.Name() == use.Name })
		switch {
		case old < 0:
		case i < 0:
			return refuse(Conflict, "%s.arguments: an active policy version reads the argument %q, which cannot be withdrawn", at, use.Name)
		case use.InUsageRule && t.approval.Arguments[i].Type != t.declared[old].Type:
			return refuse(Conflict, "%s.arguments[%d].type: an active usage rule uses the argument, whose type cannot change", at, i)
		}
	}
	for i, a := range t.approval.Arguments {
		kept := slices.ContainsFunc(inUse, func(u ArgumentUse) bool { return u.Name == a.Name() }) &&
			slices.ContainsFunc(t.declared, func(d Argument) bool { return d.Name() == a.Name() && d.Type == a.Type })
		if kept {
			continue
		}
		if typ, ok := argumentType(t.definition.inputSchema, a.Path); !ok || typ != a.Type {
			return refuse(Invalid, "%s.arguments[%d]: the input schema of the definition gives no such property, of this type, through objects only", at, i)
		}
	}
	return nil
}

// write approves the tools read, with their definitions and declarations,
// and returns the entries of the event that records it.
func (r *approval) write(ctx context.Context, actor uuid.UUID, now time.Time) ([]reviewEntry, error) {
	if len(r.tools) == 0 {
		return nil, nil
	}
	params := catalogdb.ApproveToolsParams{ApprovedBy: actor, ApprovedAt: now}
	marks := catalogdb.MarkDefinitionsApprovedParams{ApprovedBy: actor, ApprovedAt: now}
	var args catalogdb.InsertToolArgumentsParams
	entries := make([]reviewEntry, len(r.tools))
	for i, t := range r.tools {
		a := t.approval
		var hash []byte
		if a.Definition != "" {
			var err error
			if hash, err = hex.DecodeString(a.Definition); err != nil {
				return nil, fmt.Errorf("decoding a definition hash: %w", err)
			}
			marks.ToolIds, marks.Definitions = append(marks.ToolIds, a.Tool), append(marks.Definitions, hash)
		}
		params.Ids, params.Definitions = append(params.Ids, a.Tool), append(params.Definitions, hash)
		params.ReadOnly = append(params.ReadOnly, a.Classification.ReadOnly)
		params.Destructive = append(params.Destructive, a.Classification.Destructive)
		params.OpenWorld = append(params.OpenWorld, a.Classification.OpenWorld)
		declared := slices.SortedFunc(slices.Values(a.Arguments), func(x, y Argument) int { return strings.Compare(x.Name(), y.Name()) })
		for _, d := range declared {
			args.ToolIds, args.Names = append(args.ToolIds, a.Tool), append(args.Names, d.Name())
			args.Paths, args.Transforms = append(args.Paths, strings.Join(d.Path, ".")), append(args.Transforms, d.Transform)
			args.Types = append(args.Types, d.Type)
		}
		ref, err := toolReference(t.row, t.serverRef)
		if err != nil {
			return nil, err
		}
		argsHash, err := argumentsSHA256(declared)
		if err != nil {
			return nil, err
		}
		entries[i] = reviewEntry{
			Type: "tool", Key: t.row.Key, ReferenceSHA256: sha256Hex(ref), AgentID: optionalID(t.row.AgentID),
			Definition: a.Definition, ArgumentsSHA256: argsHash,
			Classification: &eventClassification{
				ReadOnly: a.Classification.ReadOnly, Destructive: a.Classification.Destructive, OpenWorld: a.Classification.OpenWorld,
			},
		}
	}
	if err := r.q.ApproveTools(ctx, params); err != nil {
		return nil, fmt.Errorf("approving the tools: %w", err)
	}
	if err := r.q.MarkDefinitionsApproved(ctx, marks); err != nil {
		return nil, fmt.Errorf("recording the definitions' approval: %w", err)
	}
	if err := r.q.DeleteToolArguments(ctx, params.Ids); err != nil {
		return nil, fmt.Errorf("withdrawing the tools' former arguments: %w", err)
	}
	if err := r.q.InsertToolArguments(ctx, args); err != nil {
		return nil, fmt.Errorf("declaring the tools' arguments: %w", err)
	}
	return entries, nil
}

// settle takes out of the inbox the review items of the server and the tools
// approved, once nothing of them waits for review.
func (r *approval) settle(ctx context.Context, now time.Time) error {
	items := reviewItems{}
	if r.server != nil {
		items.add(subjectServer, r.server.ID)
	}
	for _, t := range r.tools {
		items.add(subjectTool, t.row.ID)
	}
	return items.settle(ctx, r.q, now)
}

// definition reads a stored definition in a transaction.
func (c *Catalog) definition(ctx context.Context, q *catalogdb.Queries, sha256 string) ([]byte, error) {
	hash, err := hex.DecodeString(sha256)
	if err != nil {
		return nil, fmt.Errorf("decoding a definition hash: %w", err)
	}
	canonical, err := q.GetDefinition(ctx, hash)
	if err != nil {
		return nil, fmt.Errorf("reading a definition: %w", err)
	}
	return canonical, nil
}

// decline is a decline in one transaction: by whom, when and why, and what it
// declined.
type decline struct {
	c       *Catalog
	actor   uuid.UUID
	caller  auth.Principal
	reason  string
	now     time.Time
	count   Declined
	entries []reviewEntry
	// declinedTools and declinedModels are the entries declined themselves,
	// which took a new version already.
	declinedTools, declinedModels map[uuid.UUID]bool
	// items are the entries of which the decline declined something, whose
	// review items leave the inbox once nothing of them waits.
	items reviewItems
}

// newDecline checks the caller and the reason of a decline, before anything
// is read.
func (c *Catalog) newDecline(ctx context.Context, caller auth.Principal, reason string) (*decline, error) {
	actor, err := c.reviewer(ctx, caller)
	if err != nil {
		return nil, err
	}
	if err := checkReason("reason", reason, true); err != nil {
		return nil, err
	}
	return &decline{
		c: c, actor: actor, caller: caller, reason: reason, now: c.clk.Now().UTC(),
		declinedTools: map[uuid.UUID]bool{}, declinedModels: map[uuid.UUID]bool{}, items: reviewItems{},
	}, nil
}

// checkReason refuses a reason or a comment that people write, which is
// empty when it is required, blank, longer than maxReason characters, not
// UTF-8, or holds a NUL, which the database cannot store.
func checkReason(field, s string, required bool) error {
	switch {
	case s == "" && !required:
		return nil
	case strings.TrimSpace(s) == "" && required:
		return refuse(Invalid, "%s: required", field)
	case strings.TrimSpace(s) == "":
		return refuse(Invalid, "%s: blank", field)
	case utf8.RuneCountInString(s) > maxReason:
		return refuse(Invalid, "%s: at most %d characters", field, maxReason)
	case !utf8.ValidString(s) || strings.ContainsRune(s, 0):
		return refuse(Invalid, "%s: not UTF-8, or holds a NUL", field)
	}
	return nil
}

// servers declines the servers that wait for review: one by its ID, or those
// that an agent's reports brought.
func (d *decline) servers(ctx context.Context, q *catalogdb.Queries, id, agent *uuid.UUID) error {
	rows, err := q.DeclineServers(ctx, catalogdb.DeclineServersParams{
		DeclinedBy: d.actor, DeclinedAt: d.now, Reason: d.reason, ID: id, AgentID: agent,
	})
	if err != nil {
		return fmt.Errorf("declining servers: %w", err)
	}
	for _, s := range rows {
		d.items.add(subjectServer, s.ID)
		d.entries = append(d.entries, reviewEntry{Type: "server", Key: s.Key, ReferenceSHA256: sha256Hex(s.Reference)})
	}
	d.count.Servers += len(rows)
	return nil
}

// tools declines the discovered tools that wait for review themselves, as
// servers does.
func (d *decline) tools(ctx context.Context, q *catalogdb.Queries, id, agent *uuid.UUID) error {
	rows, err := q.DeclineTools(ctx, catalogdb.DeclineToolsParams{
		DeclinedBy: d.actor, DeclinedAt: d.now, Reason: d.reason, ID: id, AgentID: agent,
	})
	if err != nil {
		return fmt.Errorf("declining tools: %w", err)
	}
	entries, err := toolEntries(ctx, q, rows)
	if err != nil {
		return err
	}
	for i, t := range rows {
		d.declinedTools[t.ID] = true
		d.items.add(subjectTool, t.ID)
		d.entries = append(d.entries, entries[i])
	}
	d.count.Tools += len(rows)
	return nil
}

// definitions declines the definitions that wait for review: those of a
// tool, or the one given, or those that an agent's reports brought. The tools
// whose definitions it declines take a new version.
func (d *decline) definitions(ctx context.Context, q *catalogdb.Queries, tool *uuid.UUID, hash []byte, agent *uuid.UUID) error {
	rows, err := q.DeclineDefinitions(ctx, catalogdb.DeclineDefinitionsParams{
		DeclinedBy: d.actor, DeclinedAt: d.now, Reason: d.reason, ToolID: tool, DefinitionSha256: hash, AgentID: agent,
	})
	if err != nil {
		return fmt.Errorf("declining definitions: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	var ids, touched []uuid.UUID
	for _, row := range rows {
		if !slices.Contains(ids, row.ToolID) {
			ids = append(ids, row.ToolID)
			d.items.add(subjectTool, row.ToolID)
			if !d.declinedTools[row.ToolID] {
				touched = append(touched, row.ToolID)
			}
		}
	}
	if err := q.TouchTools(ctx, touched); err != nil {
		return fmt.Errorf("moving the versions of tools: %w", err)
	}
	tools, err := q.ToolsForReview(ctx, ids)
	if err != nil {
		return fmt.Errorf("reading the tools of the declined definitions: %w", err)
	}
	entries, err := toolEntries(ctx, q, tools)
	if err != nil {
		return err
	}
	byTool := make(map[uuid.UUID]reviewEntry, len(tools))
	for i, t := range tools {
		byTool[t.ID] = entries[i]
	}
	for _, row := range rows {
		e := byTool[row.ToolID]
		e.Definition = hex.EncodeToString(row.DefinitionSha256)
		d.entries = append(d.entries, e)
	}
	d.count.Definitions += len(rows)
	return nil
}

// models declines the discovered models that wait for review themselves, as
// servers does.
func (d *decline) models(ctx context.Context, q *catalogdb.Queries, id, agent *uuid.UUID) error {
	rows, err := q.DeclineModels(ctx, catalogdb.DeclineModelsParams{
		DeclinedBy: d.actor, DeclinedAt: d.now, Reason: d.reason, ID: id, AgentID: agent,
	})
	if err != nil {
		return fmt.Errorf("declining models: %w", err)
	}
	for _, m := range rows {
		ref, err := modelReference(m)
		if err != nil {
			return err
		}
		d.declinedModels[m.ID] = true
		d.items.add(subjectModel, m.ID)
		d.entries = append(d.entries, reviewEntry{Type: "model", Key: m.Key, ReferenceSHA256: sha256Hex(ref)})
	}
	d.count.Models += len(rows)
	return nil
}

// digests declines the digests that wait for review, as definitions does.
func (d *decline) digests(ctx context.Context, q *catalogdb.Queries, model *uuid.UUID, digest *string, agent *uuid.UUID) error {
	rows, err := q.DeclineDigests(ctx, catalogdb.DeclineDigestsParams{
		DeclinedBy: d.actor, DeclinedAt: d.now, Reason: d.reason, ModelID: model, Digest: digest, AgentID: agent,
	})
	if err != nil {
		return fmt.Errorf("declining digests: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	var ids, touched []uuid.UUID
	for _, row := range rows {
		if !slices.Contains(ids, row.ModelID) {
			ids = append(ids, row.ModelID)
			d.items.add(subjectModel, row.ModelID)
			if !d.declinedModels[row.ModelID] {
				touched = append(touched, row.ModelID)
			}
		}
	}
	if err := q.TouchModels(ctx, touched); err != nil {
		return fmt.Errorf("moving the versions of models: %w", err)
	}
	models, err := q.ModelsForReview(ctx, ids)
	if err != nil {
		return fmt.Errorf("reading the models of the declined digests: %w", err)
	}
	for _, row := range rows {
		m := models[slices.IndexFunc(models, func(m catalogdb.WhitetowerCatalogModel) bool { return m.ID == row.ModelID })]
		ref, err := modelReference(m)
		if err != nil {
			return err
		}
		d.entries = append(d.entries, reviewEntry{Type: "model", Key: m.Key, ReferenceSHA256: sha256Hex(ref), Digest: row.Digest})
	}
	d.count.Digests += len(rows)
	return nil
}

// record takes out of the inbox the review items of the entries of which
// nothing waits any more, and records what the decline declined, if
// anything: by the reviewer, with the reason, and the agent whose reports
// brought it when it declined everything an agent brought.
func (d *decline) record(ctx context.Context, tx *db.Tx, agent *uuid.UUID) error {
	if err := d.items.settle(ctx, catalogdb.New(tx), d.now); err != nil {
		return err
	}
	data := map[string]any{"actor": actorOf(d.caller), "reason": d.reason}
	if agent != nil {
		data["agent_id"] = agent.String()
	}
	return d.c.recordReview(ctx, tx, "whitetower.catalog.declined.v1", data, d.entries)
}

// reviewEntry is an entry of a catalog.approved or a catalog.declined event:
// an entry by key and by the SHA-256 of its reference, never by a reference
// in clear, a description or a schema (NFR-20, CORE-11), with what was
// approved or declined of it.
type reviewEntry struct {
	Type            string `json:"type"`
	Key             string `json:"key"`
	ReferenceSHA256 string `json:"reference_sha256"`
	// AgentID is the agent of the agent's own tool, whose key is unique only
	// within it.
	AgentID         string               `json:"agent_id,omitempty"`
	Definition      string               `json:"definition,omitempty"`
	Classification  *eventClassification `json:"classification,omitempty"`
	ArgumentsSHA256 string               `json:"arguments_sha256,omitempty"`
	Digest          string               `json:"digest,omitempty"`
}

// eventClassification is a tool's classification, as events carry it.
type eventClassification struct {
	ReadOnly    bool `json:"read_only"`
	Destructive bool `json:"destructive"`
	OpenWorld   bool `json:"open_world"`
}

// recordReview records the entries of a decision in as many events of the
// type as eventChunks makes, each with the members of data. They have no
// subject, so that owners' audit reads, which filter on the agent, never show
// them. A decision that changed nothing records nothing.
func (c *Catalog) recordReview(ctx context.Context, tx *db.Tx, typ string, data map[string]any, entries []reviewEntry) error {
	chunks, err := eventChunks(entries)
	if err != nil {
		return err
	}
	for _, chunk := range chunks {
		d := maps.Clone(data)
		d["entries"] = chunk
		if err := c.writer.Record(ctx, tx, audit.Event{Type: typ, Data: d}); err != nil {
			return fmt.Errorf("recording the review: %w", err)
		}
	}
	return nil
}

// toolEntries returns the entries of events that name tools.
func toolEntries(ctx context.Context, q *catalogdb.Queries, tools []catalogdb.WhitetowerCatalogTool) ([]reviewEntry, error) {
	var servers []uuid.UUID
	for _, t := range tools {
		if t.ServerID != nil {
			servers = append(servers, *t.ServerID)
		}
	}
	refs := map[uuid.UUID]string{}
	if len(servers) > 0 {
		rows, err := q.ServerReferences(ctx, servers)
		if err != nil {
			return nil, fmt.Errorf("reading the tools' servers: %w", err)
		}
		for _, row := range rows {
			refs[row.ID] = row.Reference
		}
	}
	entries := make([]reviewEntry, len(tools))
	for i, t := range tools {
		var serverRef string
		if t.ServerID != nil {
			serverRef = refs[*t.ServerID]
		}
		ref, err := toolReference(t, serverRef)
		if err != nil {
			return nil, err
		}
		entries[i] = reviewEntry{Type: "tool", Key: t.Key, ReferenceSHA256: sha256Hex(ref), AgentID: optionalID(t.AgentID)}
	}
	return entries, nil
}

// toolReference returns the string form of a tool's reference (contracts,
// section 4.10), from its server's reference for an MCP tool.
func toolReference(t catalogdb.WhitetowerCatalogTool, serverRef string) (string, error) {
	switch t.Kind {
	case "mcp":
		return canonicalJSON(map[string]string{"name": t.Name, "server": serverRef})
	case "builtin":
		return canonicalJSON(map[string]string{"provider": value(t.Provider), "type": value(t.Type)})
	default:
		return canonicalJSON(map[string]string{"name": t.Name})
	}
}

// modelReference returns the string form of a model's reference.
func modelReference(m catalogdb.WhitetowerCatalogModel) (string, error) {
	e := modelEntry{identity: modelIdentity{provider: m.Provider, endpoint: m.Endpoint, name: m.Name}}
	return e.reference()
}

// argumentsSHA256 returns the SHA-256 of the canonical JSON of a tool's
// declared arguments, by name, as an event names them: the audit log then
// records what was declared without carrying a schema's property names.
func argumentsSHA256(args []Argument) (string, error) {
	type declared struct {
		Name      string   `json:"name"`
		Path      []string `json:"path"`
		Transform string   `json:"transform,omitempty"`
		Type      string   `json:"type"`
	}
	list := make([]declared, len(args))
	for i, a := range args {
		list[i] = declared{Name: a.Name(), Path: a.Path, Transform: a.Transform, Type: a.Type}
	}
	canonical, err := canonicalJSON(list)
	if err != nil {
		return "", err
	}
	return sha256Hex(canonical), nil
}

// optionalID returns the string form of an ID, empty for none.
func optionalID(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}
