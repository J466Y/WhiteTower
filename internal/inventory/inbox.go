package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/inventory/inventorydb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// The inbox (plan P1-04, step 10; UI-09) holds the work and the notices that
// wait for people. P1-04 and P1-16 write its items, each addressed to one
// principal or to everyone who holds one role, and each about a subject and,
// when there is one, an agent. Work leaves every inbox once someone handles
// it. A notice asks for no action: each person it reaches has their own copy,
// and dismisses it from their own inbox (the maintainer's decision of
// 2026-10-22).

// InboxItem is an item in a person's inbox. It names its subject and its
// agent by ID only, so that a reader learns nothing more from it than reading
// the subject would tell them.
type InboxItem struct {
	ID          uuid.UUID
	Kind        string
	SubjectType string
	SubjectID   uuid.UUID
	// AgentID is the agent that the item is about, when there is one.
	AgentID *uuid.UUID
	// Role is the reader's role that the item is addressed to; empty when it
	// is addressed to the reader.
	Role      string
	CreatedAt time.Time
	// Dismissible tells a notice, which the reader dismisses from their own
	// inbox, from work.
	Dismissible bool
}

// InboxPosition is where a page of the inbox starts: after the item created
// at the time given, with the ID given, newest first.
type InboxPosition struct {
	CreatedAt time.Time
	ID        uuid.UUID
}

// dismissible reports whether items of the kind are notices, which ask for no
// action. Every other kind is work. Migration 00017 refuses the dismissal of
// any other kind in the database.
func dismissible(kind string) bool {
	switch kind {
	case "agent_changes_requested", "agent_rejected", "agent_validated", "agent_suspended", "role_granted":
		return true
	default:
		return false
	}
}

// ownerNotice returns the kind of the notice that tells an agent's primary
// owner of the advisory committee's decision on its proposal (T4 to T6), or
// the empty string for any other action.
func ownerNotice(action string) string {
	switch action {
	case "request_changes":
		return "agent_changes_requested"
	case "reject":
		return "agent_rejected"
	case "validate":
		return "agent_validated"
	default:
		return ""
	}
}

// addNotice puts a notice about the agent in the inbox of the principal, or
// of everyone who holds the role, given: one of the two.
func addNotice(ctx context.Context, q *inventorydb.Queries, kind string, principal *uuid.UUID, role *string, agentID uuid.UUID, now time.Time) error {
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generating the inbox item's ID: %w", err)
	}
	if err := q.AddInboxItem(ctx, inventorydb.AddInboxItemParams{
		ID: id, PrincipalID: principal, Role: role, Kind: kind, SubjectType: "agent", SubjectID: agentID, AgentID: agentID,
		CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("adding the notice %s about the agent to the inbox: %w", kind, err)
	}
	return nil
}

// Inbox returns a page of the open items in the caller's inbox, newest first,
// after the position given, and whether more follow. It lists the items
// addressed to the caller, and those addressed to one of the roles that the
// caller holds now, as the Authorizer reads them, and none that the caller
// may not see (inboxReader). Its read runs for at most statementTimeout.
func (inv *Inventory) Inbox(ctx context.Context, caller auth.Principal, after *InboxPosition, size int) ([]InboxItem, bool, error) {
	params, err := inv.inboxReader(ctx, caller)
	if err != nil {
		return nil, false, err
	}
	if after != nil {
		params.BeforeAt, params.BeforeID = &after.CreatedAt, &after.ID
	}
	params.PageLimit = int32(size + 1) //nolint:gosec // G115: size is at most the API's largest page
	var rows []inventorydb.InboxItemsRow
	err = inv.bounded(ctx, func(ctx context.Context, q *inventorydb.Queries) error {
		var err error
		if rows, err = q.InboxItems(ctx, params); err != nil {
			return fmt.Errorf("listing the inbox: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	more := len(rows) > size
	if more {
		rows = rows[:size]
	}
	items := make([]InboxItem, len(rows))
	for i, r := range rows {
		items[i] = inboxItemOf(r)
	}
	return items, more, nil
}

// Dismiss takes a notice out of the caller's inbox, and out of theirs only:
// everyone else it reaches keeps their own copy (the maintainer's decision of
// 2026-10-22). A break-glass session dismisses nothing (ST-20), and the
// caller needs identity.me.read. An item that is not in the caller's inbox,
// or that they may not see, as Inbox decides with the same query, is refused
// word for word as one that does not exist; work, which leaves the inbox once
// someone handles it, is refused. A notice dismissed already stays so, and
// records nothing again. Every check comes before its writes, the dismissal
// and its audit event (whitetower.inbox.item_dismissed.v1), which lock no
// agent and no governance state, so that no halt waits for them.
func (inv *Inventory) Dismiss(ctx context.Context, caller auth.Principal, id uuid.UUID) error {
	if caller.IsBreakglass {
		return refuse(Forbidden, "your roles do not permit this")
	}
	params, err := inv.inboxReader(ctx, caller)
	if err != nil {
		return err
	}
	params.ItemID, params.PageLimit = &id, 1
	return inv.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := inventorydb.New(tx)
		rows, err := q.InboxItems(ctx, params)
		if err != nil {
			return fmt.Errorf("reading the inbox item: %w", err)
		}
		if len(rows) == 0 {
			return refuse(NotFound, "no inbox item has this ID")
		}
		item := rows[0]
		if !dismissible(item.Kind) {
			return refuse(Conflict, "the item is work, which leaves the inbox once someone handles it: only a notice is dismissed")
		}
		if item.Dismissed {
			return nil
		}
		n, err := q.DismissInboxItem(ctx, inventorydb.DismissInboxItemParams{
			ItemID: id, PrincipalID: params.Reader, DismissedAt: inv.clk.Now().UTC(),
		})
		if err != nil {
			return fmt.Errorf("dismissing the notice: %w", err)
		}
		if n == 0 {
			return nil // dismissed by a request of the caller's that ran at the same time
		}
		data := map[string]any{
			"item_id": id.String(), "kind": item.Kind, "subject_type": item.SubjectType, "subject_id": item.SubjectID.String(),
			"actor": actorOf(caller),
		}
		if item.Role != nil {
			data["role"] = *item.Role
		}
		var subject string
		if item.AgentID != nil {
			subject = item.AgentID.String()
		}
		if err := inv.writer.Record(ctx, tx, audit.Event{Type: "whitetower.inbox.item_dismissed.v1", Subject: subject, Data: data}); err != nil {
			return fmt.Errorf("recording the dismissal: %w", err)
		}
		return nil
	})
}

// inboxReader returns the parameters of InboxItems that say what the
// caller's inbox shows. The caller needs identity.me.read, which a token's
// scopes must hold. Items addressed to a role reach people only, and never a
// break-glass session: a service account and a break-glass session see only
// the items addressed to their own principal. What the caller may read of
// each kind of subject comes from the Authorizer, so that a token's scopes
// and a break-glass session's limits apply: agents, all or only the active
// ones (inventory.view), with their reviews and ownership transfers; the
// catalog and requests to enable tooling (catalog.view); and every audit
// event (audit.events.read on every event, which the owner role's own grant
// is not).
func (inv *Inventory) inboxReader(ctx context.Context, caller auth.Principal) (inventorydb.InboxItemsParams, error) {
	if err := inv.authorize(ctx, caller, authz.PermissionIdentityMeRead, authz.Relationship{}); err != nil {
		return inventorydb.InboxItemsParams{}, err
	}
	reader, err := uuid.Parse(caller.ID)
	if err != nil {
		return inventorydb.InboxItemsParams{}, fmt.Errorf("the caller's ID %q: %w", caller.ID, err)
	}
	roles := []string{}
	if caller.Kind == auth.Human && !caller.IsBreakglass {
		roles = append(roles, caller.Roles...)
	}
	sees := func(perm authz.Permission, rel authz.Relationship) bool {
		return inv.authorize(ctx, caller, perm, rel) == nil
	}
	return inventorydb.InboxItemsParams{
		Reader:           reader,
		Roles:            roles,
		SeesAllAgents:    sees(authz.PermissionInventoryView, authz.Relationship{}),
		SeesActiveAgents: sees(authz.PermissionInventoryView, authz.Relationship{IsActive: true}),
		SeesCatalog:      sees(authz.PermissionCatalogView, authz.Relationship{}),
		SeesAuditEvents:  sees(authz.PermissionAuditEventsRead, authz.Relationship{}),
	}, nil
}

// inboxItemOf is how the inventory shows a row of the inbox.
func inboxItemOf(r inventorydb.InboxItemsRow) InboxItem {
	item := InboxItem{
		ID: r.ID, Kind: r.Kind, SubjectType: r.SubjectType, SubjectID: r.SubjectID, AgentID: r.AgentID,
		CreatedAt: r.CreatedAt, Dismissible: dismissible(r.Kind),
	}
	if r.Role != nil {
		item.Role = *r.Role
	}
	return item
}
