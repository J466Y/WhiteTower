package catalog

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// Enablement (plan P1-16, step 3; RFC-0002, sections 1 and 10): an agent may
// use only the tools and models enabled for it. Its owners request them, and
// the advisory committee requests them for any agent, with a reason; a person
// of the advisory committee with no part in the agent approves (HUM-04,
// ST-81), and the database refuses anyone else. Only approved entries are
// enabled, never for a retired or rejected agent. Each change makes every
// check that can refuse its caller before it takes a lock, then locks only
// the request, FOR NO KEY UPDATE: nothing here locks an agent's row or its
// governance state, or takes a governance state version, since enforcement
// points see what is enabled only in bundles, which pull request 4 rebuilds
// after commit (the design of the halt path, section 2).

// EntrySelector names an entry of the catalog by its kind and ID.
type EntrySelector struct {
	// Type is server, tool or model.
	Type string
	ID   uuid.UUID
}

// EntryRef is an entry of the catalog, with its key.
type EntryRef struct {
	Type string
	ID   uuid.UUID
	Key  string
}

// ToolingRequest is a request to enable a tool, a model or an MCP server's
// approved tools for an agent, decided once.
type ToolingRequest struct {
	ID          uuid.UUID
	Agent       uuid.UUID
	Entry       EntryRef
	Reason      string
	RequestedBy Person
	RequestedAt time.Time
	// Status is pending, approved or declined.
	Status string
	// DecidedBy and DecidedAt are nil while the request is pending.
	DecidedBy *Person
	DecidedAt *time.Time
	// Comment is the approver's comment, empty when they wrote none, or the
	// reason of a decline.
	Comment string
	// Enabled is what the approval enabled.
	Enabled []EntryRef
}

// The kinds of entries, and the statuses of a request.
var (
	entryTypes      = []string{"server", "tool", "model"}
	requestStatuses = []string{"pending", "approved", "declined"}
)

// advisory is the role that decides requests to enable tooling, and whose
// inbox shows them (RFC-0002, section 10).
const advisory = "advisory"

// RequestTooling asks, with a reason, that an approved tool or model be
// enabled for the agent, or, naming an approved MCP server, the server's
// approved tools, which the request records as they are when it is made
// (CAT-03). Only a person requests: the agent's owners for their agents, and
// the advisory committee for any. An entry that is not approved, or that is
// enabled already, an agent that is retired or rejected, and a second pending
// request for the same entry are refused. The request waits in the advisory
// committee's inbox.
func (c *Catalog) RequestTooling(ctx context.Context, caller auth.Principal, agent uuid.UUID, entry EntrySelector, reason string) (*ToolingRequest, error) {
	actor, err := personOf(caller, "only a person requests enabling tooling")
	if err != nil {
		return nil, err
	}
	if err := firstError(checkReason("reason", reason, true), oneOf("entry.type", entry.Type, entryTypes...)); err != nil {
		return nil, err
	}
	state, err := agentState(ctx, catalogdb.New(c.db), agent)
	if err != nil {
		return nil, err
	}
	own, err := c.agents.IsOwner(ctx, agent, actor)
	if err != nil {
		return nil, err
	}
	if err := c.permits(ctx, caller, authz.PermissionToolingEnableRequest, own); err != nil {
		return nil, err
	}
	if err := live(state); err != nil {
		return nil, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("generating a request's ID: %w", err)
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		named, tools, err := requestable(ctx, q, agent, entry)
		if err != nil {
			return err
		}
		now := c.clk.Now().UTC()
		params := catalogdb.InsertToolingRequestParams{ID: id, AgentID: agent, Reason: reason, RequestedBy: actor, RequestedAt: now}
		switch entry.Type {
		case "server":
			params.ServerID = &entry.ID
		case "tool":
			params.ToolID = &entry.ID
		default:
			params.ModelID = &entry.ID
		}
		if err := q.InsertToolingRequest(ctx, params); err != nil {
			if isUniqueViolation(err, "tooling_requests_one_pending") {
				return refuse(Conflict, "a request to enable this entry for the agent is pending already")
			}
			return fmt.Errorf("recording the request: %w", err)
		}
		if len(tools) > 0 {
			if err := q.InsertRequestTools(ctx, catalogdb.InsertRequestToolsParams{RequestID: id, ToolIds: tools}); err != nil {
				return fmt.Errorf("recording the tools of the request: %w", err)
			}
		}
		if err := addInboxItem(ctx, q, "tooling_request", "tooling_request", id, now); err != nil {
			return err
		}
		return c.writer.Record(ctx, tx, audit.Event{Type: "whitetower.tooling.requested.v1", Subject: agent.String(), Data: map[string]any{
			"request_id": id.String(), "entry": named, "reason": reason, "actor": toolingActor(caller),
		}})
	})
	if err != nil {
		return nil, err
	}
	return c.toolingRequest(ctx, agent, id)
}

// ApproveToolingRequest approves a pending request, and enables for the agent
// what it names that is not enabled yet. Only a person of the advisory
// committee approves, never one with a part in the agent: not the requester,
// nor anyone who is or ever was its primary owner or one of its delegates,
// nor the creator of the agent or of its use case (HUM-04, ST-81). An agent
// retired or rejected since, an entry that was disabled for the agent after
// the request was made, and a request that would enable nothing are refused.
func (c *Catalog) ApproveToolingRequest(ctx context.Context, caller auth.Principal, agent, id uuid.UUID, comment string) (*ToolingRequest, error) {
	actor, err := personOf(caller, "only a person decides a request to enable tooling")
	if err != nil {
		return nil, err
	}
	if err := checkReason("comment", comment, false); err != nil {
		return nil, err
	}
	if err := c.permits(ctx, caller, authz.PermissionToolingEnableApprove, false); err != nil {
		return nil, err
	}
	q := catalogdb.New(c.db)
	r, err := requestOf(ctx, q, agent, id)
	if err != nil {
		return nil, err
	}
	if err := authz.CheckApproval(r.RequestedBy.String(), actor.String()); err != nil {
		return nil, refuse(Forbidden, "nobody approves their own request to enable tooling")
	}
	party, err := c.agents.IsParty(ctx, agent, actor)
	if err != nil {
		return nil, err
	}
	if party {
		return nil, refuse(Forbidden, "nobody with a part in the agent approves enabling its tooling: not its owners or delegates, past or present, nor whoever created it or its use case")
	}
	if err := decidable(ctx, q, r); err != nil {
		return nil, err
	}
	if _, err := enabling(ctx, q, r); err != nil {
		return nil, err
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		r, err := q.LockToolingRequest(ctx, id)
		if err != nil {
			return fmt.Errorf("locking the request: %w", err)
		}
		// The request may have been decided, the agent retired, or its
		// entries enabled or disabled since they were read.
		if err := decidable(ctx, q, r); err != nil {
			return err
		}
		e, err := enabling(ctx, q, r)
		if err != nil {
			return err
		}
		now := c.clk.Now().UTC()
		if err := q.DecideToolingRequest(ctx, catalogdb.DecideToolingRequestParams{
			Status: "approved", DecidedBy: actor, DecidedAt: now, Comment: nonEmpty(comment), ID: id,
		}); err != nil {
			return fmt.Errorf("approving the request: %w", err)
		}
		entries, err := e.enable(ctx, q, agent, id, now)
		if err != nil {
			return err
		}
		if err := resolveInboxItems(ctx, q, "tooling_request", "tooling_request", id, now); err != nil {
			return err
		}
		return c.recordEntries(ctx, tx, "whitetower.tooling.enabled.v1", agent, map[string]any{
			"request_id": id.String(), "requested_by": r.RequestedBy.String(), "actor": toolingActor(caller),
		}, entries)
	})
	if err != nil {
		return nil, err
	}
	return c.toolingRequest(ctx, agent, id)
}

// DeclineToolingRequest declines a pending request, with a reason: nothing is
// enabled. A decline only denies, so a person of the advisory committee may
// decline their own request.
func (c *Catalog) DeclineToolingRequest(ctx context.Context, caller auth.Principal, agent, id uuid.UUID, reason string) (*ToolingRequest, error) {
	actor, err := personOf(caller, "only a person decides a request to enable tooling")
	if err != nil {
		return nil, err
	}
	if err := checkReason("reason", reason, true); err != nil {
		return nil, err
	}
	if err := c.permits(ctx, caller, authz.PermissionToolingEnableApprove, false); err != nil {
		return nil, err
	}
	r, err := requestOf(ctx, catalogdb.New(c.db), agent, id)
	if err != nil {
		return nil, err
	}
	if r.Status != "pending" {
		return nil, refuse(Conflict, "the request was decided already, and never changes")
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		r, err := q.LockToolingRequest(ctx, id)
		if err != nil {
			return fmt.Errorf("locking the request: %w", err)
		}
		if r.Status != "pending" {
			return refuse(Conflict, "the request was decided already, and never changes")
		}
		now := c.clk.Now().UTC()
		if err := q.DecideToolingRequest(ctx, catalogdb.DecideToolingRequestParams{
			Status: "declined", DecidedBy: actor, DecidedAt: now, Comment: &reason, ID: id,
		}); err != nil {
			return fmt.Errorf("declining the request: %w", err)
		}
		if err := resolveInboxItems(ctx, q, "tooling_request", "tooling_request", id, now); err != nil {
			return err
		}
		named, err := requestedEntry(ctx, q, r)
		if err != nil {
			return err
		}
		return c.writer.Record(ctx, tx, audit.Event{Type: "whitetower.tooling.request_declined.v1", Subject: agent.String(), Data: map[string]any{
			"request_id": id.String(), "entry": named, "reason": reason, "actor": toolingActor(caller),
		}})
	})
	if err != nil {
		return nil, err
	}
	return c.toolingRequest(ctx, agent, id)
}

// MaxDisableEntries bounds the entries that one disable names, as the public
// API does.
const MaxDisableEntries = 256

// DisableTooling disables at once, with a reason, tools and models enabled
// for the agent; naming an MCP server disables its tools that are enabled
// (CAT-03). The agent's owners disable its tooling, and the advisory
// committee and operators any agent's, people and service accounts alike,
// since a disable only restricts. It returns the entries it disabled, and
// leaves out one that is not enabled. It takes no version, so that it never
// waits on one; enabling again needs a new request. Pull request 4 rebuilds
// the agent's bundle after commit, and a disable never waits for that.
func (c *Catalog) DisableTooling(ctx context.Context, caller auth.Principal, agent uuid.UUID, entries []EntrySelector, reason string) ([]EntryRef, error) {
	actor, err := principalID(caller)
	if err != nil {
		return nil, err
	}
	if err := checkReason("reason", reason, true); err != nil {
		return nil, err
	}
	if len(entries) == 0 || len(entries) > MaxDisableEntries {
		return nil, refuse(Invalid, "entries: 1 to %d", MaxDisableEntries)
	}
	params := catalogdb.LockEnabledToolingParams{AgentID: agent}
	for i, e := range entries {
		if err := oneOf(fmt.Sprintf("entries[%d].type", i), e.Type, entryTypes...); err != nil {
			return nil, err
		}
		switch e.Type {
		case "server":
			params.ServerIds = append(params.ServerIds, e.ID)
		case "tool":
			params.ToolIds = append(params.ToolIds, e.ID)
		default:
			params.ModelIds = append(params.ModelIds, e.ID)
		}
	}
	if _, err := agentState(ctx, catalogdb.New(c.db), agent); err != nil {
		return nil, err
	}
	own, err := c.agents.IsOwner(ctx, agent, actor)
	if err != nil {
		return nil, err
	}
	if err := c.permits(ctx, caller, authz.PermissionToolingDisable, own); err != nil {
		return nil, err
	}
	var disabled []EntryRef
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		rows, err := q.LockEnabledTooling(ctx, params)
		if err != nil {
			return fmt.Errorf("locking the agent's enabled tooling: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		var ids, toolIDs, modelIDs []uuid.UUID
		for _, row := range rows {
			ids = append(ids, row.ID)
			if row.ToolID != nil {
				toolIDs = append(toolIDs, *row.ToolID)
			} else {
				modelIDs = append(modelIDs, *row.ModelID)
			}
		}
		if err := q.DisableTooling(ctx, catalogdb.DisableToolingParams{
			DisabledBy: actor, DisabledAt: c.clk.Now().UTC(), Reason: reason, Ids: ids,
		}); err != nil {
			return fmt.Errorf("disabling the agent's tooling: %w", err)
		}
		var named []eventEntry
		if disabled, named, err = entryRefs(ctx, q, toolIDs, modelIDs); err != nil {
			return err
		}
		return c.recordEntries(ctx, tx, "whitetower.tooling.disabled.v1", agent, map[string]any{
			"reason": reason, "actor": toolingActor(caller),
		}, named)
	})
	if err != nil {
		return nil, err
	}
	return disabled, nil
}

// entryRefs returns tools and models by their IDs, as the API and the events
// name them.
func entryRefs(ctx context.Context, q *catalogdb.Queries, toolIDs, modelIDs []uuid.UUID) ([]EntryRef, []eventEntry, error) {
	var refs []EntryRef
	var named []eventEntry
	if len(toolIDs) > 0 {
		tools, err := q.ToolsForReview(ctx, toolIDs)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the tools: %w", err)
		}
		entries, err := toolEntries(ctx, q, tools)
		if err != nil {
			return nil, nil, err
		}
		for i, t := range tools {
			refs = append(refs, EntryRef{Type: "tool", ID: t.ID, Key: t.Key})
			named = append(named, eventEntry{Type: "tool", Key: entries[i].Key, ReferenceSHA256: entries[i].ReferenceSHA256})
		}
	}
	if len(modelIDs) > 0 {
		models, err := q.ModelsForReview(ctx, modelIDs)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the models: %w", err)
		}
		for _, m := range models {
			ref, err := modelReference(m)
			if err != nil {
				return nil, nil, err
			}
			refs = append(refs, EntryRef{Type: "model", ID: m.ID, Key: m.Key})
			named = append(named, eventEntry{Type: "model", Key: m.Key, ReferenceSHA256: sha256Hex(ref)})
		}
	}
	return refs, named, nil
}

// ToolingRequests returns a page of at most size of the agent's requests,
// newest first, in any of the statuses given or in every status, before the
// request given, and whether more follow.
func (c *Catalog) ToolingRequests(ctx context.Context, agent uuid.UUID, statuses []string, before *uuid.UUID, size int) ([]ToolingRequest, bool, error) {
	limit, err := pageLimit(size)
	if err != nil {
		return nil, false, err
	}
	for _, s := range statuses {
		if err := oneOf("status", s, requestStatuses...); err != nil {
			return nil, false, err
		}
	}
	q := catalogdb.New(c.db)
	if _, err := agentState(ctx, q, agent); err != nil {
		return nil, false, err
	}
	rows, err := q.ListToolingRequests(ctx, catalogdb.ListToolingRequestsParams{
		AgentID: agent, Statuses: statuses, Before: before, PageLimit: limit,
	})
	if err != nil {
		return nil, false, fmt.Errorf("listing the agent's requests: %w", err)
	}
	requests, more := page(rows, size)
	list, err := toolingRequests(ctx, q, requests)
	return list, more, err
}

// toolingRequest returns one of the agent's requests, as a change leaves it.
func (c *Catalog) toolingRequest(ctx context.Context, agent, id uuid.UUID) (*ToolingRequest, error) {
	q := catalogdb.New(c.db)
	rows, err := q.ListToolingRequests(ctx, catalogdb.ListToolingRequestsParams{AgentID: agent, ID: &id, PageLimit: 1})
	if err != nil {
		return nil, fmt.Errorf("reading the request: %w", err)
	}
	list, err := toolingRequests(ctx, q, rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, refuse(NotFound, "no request of the agent has this ID")
	}
	return &list[0], nil
}

// personOf returns the ID of the caller, who must be a person.
func personOf(caller auth.Principal, refusal string) (uuid.UUID, error) {
	if caller.Kind != auth.Human {
		return uuid.Nil, refuse(Forbidden, "%s", refusal)
	}
	return principalID(caller)
}

// principalID returns the ID of the caller.
func principalID(caller auth.Principal) (uuid.UUID, error) {
	id, err := uuid.Parse(caller.ID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	return id, nil
}

// permits refuses a caller whom the Authorizer does not let act with perm on
// the agent, as one of its owners or not, and view the catalog, whose
// references its answers carry: within an API token's scopes, and never in a
// break-glass session. The public API checks the same before it calls the
// catalog; this check holds wherever else the catalog is called.
func (c *Catalog) permits(ctx context.Context, caller auth.Principal, perm authz.Permission, own bool) error {
	ctx = authz.ContextWithRelationship(ctx, authz.Relationship{IsOwner: own})
	for _, p := range []authz.Permission{perm, authz.PermissionCatalogView} {
		if err := c.authorizer.Authorize(ctx, &caller, string(p)); err != nil {
			return refuse(Forbidden, "your roles do not permit this")
		}
	}
	return nil
}

// toolingActor is the caller as the actor of an event of an agent's tooling,
// by pseudonymous ID (NFR-20): a person, or a service account that disabled
// tooling.
func toolingActor(caller auth.Principal) map[string]any {
	if caller.Kind == auth.ServiceAccount {
		return map[string]any{"type": "service_account", "id": caller.ID}
	}
	return map[string]any{"type": "human", "id": caller.ID}
}

// agentState returns the lifecycle state of an agent, which must exist.
func agentState(ctx context.Context, q *catalogdb.Queries, agent uuid.UUID) (string, error) {
	state, err := q.AgentLifecycle(ctx, agent)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", refuse(NotFound, "no agent has this ID")
	}
	if err != nil {
		return "", fmt.Errorf("reading the agent: %w", err)
	}
	return state, nil
}

// live refuses an agent that is retired or rejected: nothing is enabled for
// it.
func live(state string) error {
	if state == "retired" || state == "rejected" {
		return refuse(Conflict, "nothing is enabled for a %s agent", state)
	}
	return nil
}

// requestable reads the entry that a new request names, and refuses one that
// does not exist, that is not approved, that is another agent's own tool, or
// that is enabled for the agent already, as every approved tool of a server
// is. It returns the entry, as the request's event names it, and for a
// server its approved tools.
func requestable(ctx context.Context, q *catalogdb.Queries, agent uuid.UUID, entry EntrySelector) (eventEntry, []uuid.UUID, error) {
	var toolIDs, modelIDs []uuid.UUID
	var named eventEntry
	switch entry.Type {
	case "server":
		s, err := q.ServerForReview(ctx, entry.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return eventEntry{}, nil, refuse(NotFound, "no server has this ID")
		}
		if err != nil {
			return eventEntry{}, nil, fmt.Errorf("reading the server: %w", err)
		}
		if s.Status != "approved" {
			return eventEntry{}, nil, refuse(Conflict, "only an approved entry of the catalog is enabled")
		}
		tools, err := q.ApprovedToolsOfServer(ctx, &s.ID)
		if err != nil {
			return eventEntry{}, nil, fmt.Errorf("reading the server's tools: %w", err)
		}
		if len(tools) == 0 {
			return eventEntry{}, nil, refuse(Conflict, "the server has no approved tool to enable")
		}
		for _, t := range tools {
			toolIDs = append(toolIDs, t.ID)
		}
		named = eventEntry{Type: "server", Key: s.Key, ReferenceSHA256: sha256Hex(s.Reference)}
	case "tool":
		tools, err := q.ToolsForReview(ctx, []uuid.UUID{entry.ID})
		if err != nil {
			return eventEntry{}, nil, fmt.Errorf("reading the tool: %w", err)
		}
		switch {
		case len(tools) == 0:
			return eventEntry{}, nil, refuse(NotFound, "no tool has this ID")
		case tools[0].AgentID != nil && *tools[0].AgentID != agent:
			return eventEntry{}, nil, refuse(Conflict, "an agent's own tool is enabled only for its agent")
		case tools[0].Status != "approved":
			return eventEntry{}, nil, refuse(Conflict, "only an approved entry of the catalog is enabled")
		}
		entries, err := toolEntries(ctx, q, tools)
		if err != nil {
			return eventEntry{}, nil, err
		}
		toolIDs, named = []uuid.UUID{entry.ID}, eventEntry{Type: "tool", Key: entries[0].Key, ReferenceSHA256: entries[0].ReferenceSHA256}
	default:
		models, err := q.ModelsForReview(ctx, []uuid.UUID{entry.ID})
		if err != nil {
			return eventEntry{}, nil, fmt.Errorf("reading the model: %w", err)
		}
		if len(models) == 0 {
			return eventEntry{}, nil, refuse(NotFound, "no model has this ID")
		}
		if models[0].Status != "approved" {
			return eventEntry{}, nil, refuse(Conflict, "only an approved entry of the catalog is enabled")
		}
		ref, err := modelReference(models[0])
		if err != nil {
			return eventEntry{}, nil, err
		}
		modelIDs, named = []uuid.UUID{entry.ID}, eventEntry{Type: "model", Key: models[0].Key, ReferenceSHA256: sha256Hex(ref)}
	}
	enabled, err := q.EnabledFor(ctx, catalogdb.EnabledForParams{AgentID: agent, ToolIds: toolIDs, ModelIds: modelIDs})
	if err != nil {
		return eventEntry{}, nil, fmt.Errorf("reading what is enabled for the agent: %w", err)
	}
	if len(enabled) == len(toolIDs)+len(modelIDs) {
		return eventEntry{}, nil, refuse(Conflict, "what the request would name is enabled for the agent already")
	}
	if entry.Type != "server" {
		toolIDs = nil
	}
	return named, toolIDs, nil
}

// requestOf reads one of the agent's requests, without a lock.
func requestOf(ctx context.Context, q *catalogdb.Queries, agent, id uuid.UUID) (catalogdb.WhitetowerToolingRequest, error) {
	r, err := q.ToolingRequestForDecision(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && r.AgentID != agent {
		return catalogdb.WhitetowerToolingRequest{}, refuse(NotFound, "no request of the agent has this ID")
	}
	if err != nil {
		return catalogdb.WhitetowerToolingRequest{}, fmt.Errorf("reading the request: %w", err)
	}
	return r, nil
}

// decidable refuses an approval of a request that was decided already, or
// whose agent is retired or rejected.
func decidable(ctx context.Context, q *catalogdb.Queries, r catalogdb.WhitetowerToolingRequest) error {
	if r.Status != "pending" {
		return refuse(Conflict, "the request was decided already, and never changes")
	}
	state, err := agentState(ctx, q, r.AgentID)
	if err != nil {
		return err
	}
	return live(state)
}

// enablement is what an approval enables: the tools or the model that its
// request names and that are not enabled for the agent yet, by their IDs.
type enablement struct {
	tools, models []uuid.UUID
}

// enabling reads what an approval of the request would enable. It refuses
// the approval when an entry that the request names was disabled for the
// agent after the request was made, which asks again, and when everything it
// names is enabled already.
func enabling(ctx context.Context, q *catalogdb.Queries, r catalogdb.WhitetowerToolingRequest) (*enablement, error) {
	var toolIDs, modelIDs []uuid.UUID
	switch {
	case r.ToolID != nil:
		toolIDs = []uuid.UUID{*r.ToolID}
	case r.ModelID != nil:
		modelIDs = []uuid.UUID{*r.ModelID}
	default:
		var err error
		if toolIDs, err = q.RequestTools(ctx, r.ID); err != nil {
			return nil, fmt.Errorf("reading the tools of the request: %w", err)
		}
	}
	disabled, err := q.DisabledSince(ctx, catalogdb.DisabledSinceParams{AgentID: r.AgentID, Since: r.RequestedAt, ToolIds: toolIDs, ModelIds: modelIDs})
	if err != nil {
		return nil, fmt.Errorf("reading the agent's disables: %w", err)
	}
	if disabled {
		return nil, refuse(Conflict, "an entry that the request names was disabled for the agent after the request was made: ask again")
	}
	enabled, err := q.EnabledFor(ctx, catalogdb.EnabledForParams{AgentID: r.AgentID, ToolIds: toolIDs, ModelIds: modelIDs})
	if err != nil {
		return nil, fmt.Errorf("reading what is enabled for the agent: %w", err)
	}
	isEnabled := func(id uuid.UUID) bool {
		return slices.ContainsFunc(enabled, func(e catalogdb.EnabledForRow) bool {
			return e.ToolID != nil && *e.ToolID == id || e.ModelID != nil && *e.ModelID == id
		})
	}
	e := &enablement{tools: slices.DeleteFunc(toolIDs, isEnabled), models: slices.DeleteFunc(modelIDs, isEnabled)}
	if len(e.tools) == 0 && len(e.models) == 0 {
		return nil, refuse(Conflict, "everything that the request names is enabled for the agent already: decline it")
	}
	return e, nil
}

// enable enables what e holds for the agent, from the approved request, and
// returns the entries it enabled, as its events name them. It refuses the
// approval if a concurrent one enabled all of them first.
func (e *enablement) enable(ctx context.Context, q *catalogdb.Queries, agent, request uuid.UUID, now time.Time) ([]eventEntry, error) {
	var toolIDs, modelIDs []uuid.UUID
	for _, model := range e.models {
		id, err := uuid.NewV7()
		if err != nil {
			return nil, fmt.Errorf("generating an enablement's ID: %w", err)
		}
		n, err := q.EnableModel(ctx, catalogdb.EnableModelParams{ID: id, AgentID: agent, ModelID: &model, RequestID: request, EnabledAt: now})
		if err != nil {
			return nil, fmt.Errorf("enabling the model: %w", err)
		}
		if n == 1 {
			modelIDs = append(modelIDs, model)
		}
	}
	if len(e.tools) > 0 {
		params := catalogdb.EnableToolsParams{AgentID: agent, ToolIds: e.tools, RequestID: request, EnabledAt: now}
		for range e.tools {
			id, err := uuid.NewV7()
			if err != nil {
				return nil, fmt.Errorf("generating an enablement's ID: %w", err)
			}
			params.Ids = append(params.Ids, id)
		}
		enabled, err := q.EnableTools(ctx, params)
		if err != nil {
			return nil, fmt.Errorf("enabling the tools: %w", err)
		}
		for _, id := range enabled {
			if id != nil {
				toolIDs = append(toolIDs, *id)
			}
		}
	}
	if len(toolIDs) == 0 && len(modelIDs) == 0 {
		return nil, refuse(Conflict, "everything that the request names is enabled for the agent already: decline it")
	}
	_, named, err := entryRefs(ctx, q, toolIDs, modelIDs)
	return named, err
}

// requestedEntry returns the entry that a request names, as its events name
// it.
func requestedEntry(ctx context.Context, q *catalogdb.Queries, r catalogdb.WhitetowerToolingRequest) (eventEntry, error) {
	switch {
	case r.ServerID != nil:
		s, err := q.ServerForReview(ctx, *r.ServerID)
		if err != nil {
			return eventEntry{}, fmt.Errorf("reading the server: %w", err)
		}
		return eventEntry{Type: "server", Key: s.Key, ReferenceSHA256: sha256Hex(s.Reference)}, nil
	case r.ToolID != nil:
		tools, err := q.ToolsForReview(ctx, []uuid.UUID{*r.ToolID})
		if err != nil {
			return eventEntry{}, fmt.Errorf("reading the tool: %w", err)
		}
		entries, err := toolEntries(ctx, q, tools)
		if err != nil || len(entries) != 1 {
			return eventEntry{}, fmt.Errorf("naming the tool: %d entries, %w", len(entries), err)
		}
		return eventEntry{Type: "tool", Key: entries[0].Key, ReferenceSHA256: entries[0].ReferenceSHA256}, nil
	default:
		models, err := q.ModelsForReview(ctx, []uuid.UUID{*r.ModelID})
		if err != nil || len(models) != 1 {
			return eventEntry{}, fmt.Errorf("reading the model: %d models, %w", len(models), err)
		}
		ref, err := modelReference(models[0])
		if err != nil {
			return eventEntry{}, err
		}
		return eventEntry{Type: "model", Key: models[0].Key, ReferenceSHA256: sha256Hex(ref)}, nil
	}
}

// recordEntries records the entries of a change of the agent's tooling in as
// many events of the type as eventChunks makes, each with the members of
// data and the agent as its subject.
func (c *Catalog) recordEntries(ctx context.Context, tx *db.Tx, typ string, agent uuid.UUID, data map[string]any, entries []eventEntry) error {
	chunks, err := eventChunks(entries)
	if err != nil {
		return err
	}
	for _, chunk := range chunks {
		d := maps.Clone(data)
		d["entries"] = chunk
		if err := c.writer.Record(ctx, tx, audit.Event{Type: typ, Subject: agent.String(), Data: d}); err != nil {
			return fmt.Errorf("recording the change of the agent's tooling: %w", err)
		}
	}
	return nil
}

// toolingRequests returns the requests of rows, with what each approval
// enabled.
func toolingRequests(ctx context.Context, q *catalogdb.Queries, rows []catalogdb.ListToolingRequestsRow) ([]ToolingRequest, error) {
	requests := make([]ToolingRequest, len(rows))
	ids := make([]uuid.UUID, len(rows))
	byID := make(map[uuid.UUID]*ToolingRequest, len(rows))
	for i, row := range rows {
		r := ToolingRequest{
			ID: row.ID, Agent: row.AgentID, Reason: row.Reason, RequestedAt: row.RequestedAt, Status: row.Status,
			RequestedBy: Person{ID: row.RequestedBy, DisplayName: row.RequesterName, Status: row.RequesterStatus},
			DecidedAt:   row.DecidedAt, Comment: value(row.Comment),
		}
		switch {
		case row.ServerID != nil:
			r.Entry = EntryRef{Type: "server", ID: *row.ServerID, Key: row.EntryKey}
		case row.ToolID != nil:
			r.Entry = EntryRef{Type: "tool", ID: *row.ToolID, Key: row.EntryKey}
		default:
			r.Entry = EntryRef{Type: "model", ID: *row.ModelID, Key: row.EntryKey}
		}
		if row.DecidedBy != nil {
			r.DecidedBy = &Person{ID: *row.DecidedBy, DisplayName: value(row.DeciderName), Status: value(row.DeciderStatus)}
		}
		requests[i], ids[i] = r, row.ID
		byID[row.ID] = &requests[i]
	}
	if len(ids) == 0 {
		return requests, nil
	}
	enabled, err := q.EnabledByRequests(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("reading what the requests enabled: %w", err)
	}
	for _, e := range enabled {
		ref := EntryRef{Type: "tool", Key: e.Key}
		if e.ToolID != nil {
			ref.ID = *e.ToolID
		} else {
			ref.Type, ref.ID = "model", *e.ModelID
		}
		r := byID[e.RequestID]
		r.Enabled = append(r.Enabled, ref)
	}
	return requests, nil
}

// addInboxItem puts an item of the catalog in the advisory committee's inbox
// (P1-04, step 10).
func addInboxItem(ctx context.Context, q *catalogdb.Queries, kind, subjectType string, subject uuid.UUID, now time.Time) error {
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generating an inbox item's ID: %w", err)
	}
	role := advisory
	if err := q.AddInboxItem(ctx, catalogdb.AddInboxItemParams{
		ID: id, Role: &role, Kind: kind, SubjectType: subjectType, SubjectID: subject, CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("adding an inbox item: %w", err)
	}
	return nil
}

// resolveInboxItems takes the items of a kind about a subject out of every
// inbox.
func resolveInboxItems(ctx context.Context, q *catalogdb.Queries, kind, subjectType string, subject uuid.UUID, now time.Time) error {
	if err := q.ResolveInboxItems(ctx, catalogdb.ResolveInboxItemsParams{
		ResolvedAt: &now, Kind: kind, SubjectType: subjectType, SubjectID: subject,
	}); err != nil {
		return fmt.Errorf("resolving inbox items: %w", err)
	}
	return nil
}

// isUniqueViolation reports whether err is a violation of the named unique
// constraint or index.
func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
