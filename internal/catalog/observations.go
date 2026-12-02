package catalog

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
)

// The observations of reports (plan P1-16, step 4; RFC-0002, section 4.2).
// For each agent, the core keeps what each instance's latest report holds:
// each entry, with a tool's origin and definition hash and a model's digest,
// and when it was first and last seen, so that people see the tooling that
// waits for a decision, and the enabled tooling an agent no longer has. A
// report replaces its instance's previous one for the agent: what it leaves
// out is marked as no longer observed, never deleted. Reports arrive often,
// so one that changes nothing writes nothing, and an observation's last seen
// time moves at most once an hour (the reviewer's decision 10 of
// 2026-12-02).

// observedEvery is how often an observation's last seen time moves.
const observedEvery = time.Hour

// heldEntry is an entry that a source holds for an agent, by the ID of its
// kind.
type heldEntry struct {
	server, tool, model *uuid.UUID
}

// id returns the entry's ID.
func (h heldEntry) id() uuid.UUID {
	return *firstID(h.server, h.tool, h.model)
}

// unchanged reports whether recording the report would write nothing: it
// brings nothing new, the entries it names were seen within seenEvery, and
// the instance's observations of the agent hold exactly what it names, with
// the same origins, definitions and digests, seen within observedEvery. It
// reads without a lock, and also returns the definitions the core lacks of
// what the report names, which the answer to an unchanged report still asks
// for.
func unchanged(ctx context.Context, q *catalogdb.Queries, instance uuid.UUID, report Report, now time.Time) (bool, []string, error) {
	r, err := record(ctx, q, report, now, nil, true)
	if err != nil || r.writes {
		return false, nil, err
	}
	current, err := q.ReportedObservations(ctx, catalogdb.ReportedObservationsParams{AgentID: report.Agent, InstanceID: &instance})
	if err != nil {
		return false, nil, fmt.Errorf("reading the instance's observations of the agent: %w", err)
	}
	if len(current) != len(r.named) {
		return false, nil, nil
	}
	held := map[uuid.UUID]catalogdb.ReportedObservationsRow{}
	for _, row := range current {
		held[heldEntry{row.ServerID, row.ToolID, row.ModelID}.id()] = row
	}
	staleBefore := now.Add(-observedEvery)
	for _, e := range r.named {
		row, ok := held[e.id]
		if !ok || row.LastSeenAt.Before(staleBefore) || !e.observes(row) {
			return false, nil, nil
		}
	}
	missing, err := r.missingDefinitions(ctx)
	if err != nil {
		return false, nil, err
	}
	return true, missing, nil
}

// observes reports whether an observation holds what the report says of the
// entry.
func (e *namedEntry) observes(row catalogdb.ReportedObservationsRow) bool {
	return value(row.Origin) == e.origin && hex.EncodeToString(row.DefinitionSha256) == e.definition && value(row.Digest) == e.digest
}

// observeReported replaces the instance's observations of the agent with the
// entries that its report named, in a transaction under the agent's lock,
// and returns what the report added to them and removed from them. It writes
// only the observations that are new, that changed, or whose last seen time
// is older than observedEvery, in the order of their entries' IDs, and ends
// the others only when some are left out.
func observeReported(ctx context.Context, q *catalogdb.Queries, instance, agent uuid.UUID, named []namedEntry, now time.Time) ([]change, error) {
	current, err := q.ReportedObservations(ctx, catalogdb.ReportedObservationsParams{AgentID: agent, InstanceID: &instance})
	if err != nil {
		return nil, fmt.Errorf("reading the instance's observations of the agent: %w", err)
	}
	held := map[uuid.UUID]catalogdb.ReportedObservationsRow{}
	previous := make([]heldEntry, len(current))
	for i, row := range current {
		previous[i] = heldEntry{row.ServerID, row.ToolID, row.ModelID}
		held[previous[i].id()] = row
	}
	staleBefore := now.Add(-observedEvery)
	sorted := slices.SortedFunc(slices.Values(named), func(a, b namedEntry) int { return bytes.Compare(a.id[:], b.id[:]) })
	params := catalogdb.ObserveReportedParams{AgentID: agent, InstanceID: instance, SeenAt: now}
	ids := make([]uuid.UUID, len(sorted))
	for i, e := range sorted {
		ids[i] = e.id
		if row, ok := held[e.id]; ok && !row.LastSeenAt.Before(staleBefore) && e.observes(row) {
			continue
		}
		definition, err := hex.DecodeString(e.definition)
		if err != nil {
			return nil, fmt.Errorf("decoding a definition hash: %w", err)
		}
		id, err := uuid.NewV7()
		if err != nil {
			return nil, fmt.Errorf("generating an observation's ID: %w", err)
		}
		params.Ids, params.Kinds, params.EntryIds = append(params.Ids, id), append(params.Kinds, e.Type), append(params.EntryIds, e.id)
		params.Origins, params.Definitions, params.Digests = append(params.Origins, e.origin), append(params.Definitions, definition), append(params.Digests, e.digest)
	}
	if len(params.Ids) > 0 {
		if err := q.ObserveReported(ctx, params); err != nil {
			return nil, fmt.Errorf("recording what the instance reports: %w", err)
		}
	}
	if slices.ContainsFunc(previous, func(h heldEntry) bool { return !slices.Contains(ids, h.id()) }) {
		if err := q.EndReportedObservations(ctx, catalogdb.EndReportedObservationsParams{
			EndedAt: &now, AgentID: agent, InstanceID: &instance, EntryIds: nonNil(ids),
		}); err != nil {
			return nil, fmt.Errorf("marking what the instance no longer reports: %w", err)
		}
	}
	return changesOf(ctx, q, previous, named)
}
