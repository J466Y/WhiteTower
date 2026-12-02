package catalog

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
)

// The catalog's items in the advisory committee's inbox (P1-04, step 10). An
// entry that waits for review, itself or by a new definition or digest, has
// one open item of kind catalog_review, about the entry: a report or a
// declaration that makes an entry wait puts one there, unless one is open
// already, and a decision takes it out once nothing of the entry waits. A
// request to enable tooling has an item of kind tooling_request until it is
// decided.

// The kinds of subjects of the catalog's review items.
const (
	subjectServer = "catalog_server"
	subjectTool   = "catalog_tool"
	subjectModel  = "catalog_model"
)

// reviewItems are the entries whose review items a change puts in or takes
// out of the inbox: the kind of subject of each, by its ID.
type reviewItems map[uuid.UUID]string

// add adds entries of one kind.
func (r reviewItems) add(subjectType string, ids ...uuid.UUID) {
	for _, id := range ids {
		r[id] = subjectType
	}
}

// ids returns the entries in the order of their IDs, so that two changes
// that put items in the inbox for the same entries never wait for each other
// in a cycle.
func (r reviewItems) ids() []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(r))
	for id := range r {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// put puts in the advisory committee's inbox an item for each entry that has
// none open.
func (r reviewItems) put(ctx context.Context, q *catalogdb.Queries, now time.Time) error {
	if len(r) == 0 {
		return nil
	}
	params := catalogdb.AddReviewItemsParams{CreatedAt: now}
	for _, subject := range r.ids() {
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("generating an inbox item's ID: %w", err)
		}
		params.Ids = append(params.Ids, id)
		params.SubjectTypes = append(params.SubjectTypes, r[subject])
		params.SubjectIds = append(params.SubjectIds, subject)
	}
	if err := q.AddReviewItems(ctx, params); err != nil {
		return fmt.Errorf("putting the entries that wait for review in the inbox: %w", err)
	}
	return nil
}

// settle takes out of every inbox the items about the entries of which
// nothing waits for review any more.
func (r reviewItems) settle(ctx context.Context, q *catalogdb.Queries, now time.Time) error {
	if len(r) == 0 {
		return nil
	}
	if err := q.SettleReviewItems(ctx, catalogdb.SettleReviewItemsParams{ResolvedAt: &now, Ids: r.ids()}); err != nil {
		return fmt.Errorf("taking the entries reviewed out of the inbox: %w", err)
	}
	return nil
}

// addInboxItem puts an item of the catalog about an agent in the advisory
// committee's inbox (P1-04, step 10).
func addInboxItem(ctx context.Context, q *catalogdb.Queries, kind, subjectType string, subject, agent uuid.UUID, now time.Time) error {
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generating an inbox item's ID: %w", err)
	}
	role := advisory
	if err := q.AddInboxItem(ctx, catalogdb.AddInboxItemParams{
		ID: id, Role: &role, Kind: kind, SubjectType: subjectType, SubjectID: subject, AgentID: agent, CreatedAt: now,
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
