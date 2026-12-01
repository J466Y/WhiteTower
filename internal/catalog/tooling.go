package catalog

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
)

// An agent's tooling as it stands (UI-10): what is enabled for it, and what
// its enforcement points report and people declare of it. An entry stays
// listed while it is enabled, even once no source holds it any more.

// AgentToolingEntry is an entry of the catalog as it stands for an agent.
type AgentToolingEntry struct {
	Entry  EntryRef
	Status string
	// Enabled tells whether the entry is enabled for the agent; a server is
	// when one of its tools is. EnabledAt, Request and LastUsedAt are a
	// tool's or a model's enablement, nil for a server and for an entry not
	// enabled; LastUsedAt is nil, too, until the agent uses it.
	Enabled    bool
	EnabledAt  *time.Time
	Request    *uuid.UUID
	LastUsedAt *time.Time
	// Declared tells whether the latest declaration of the agent's tooling
	// holds the entry.
	Declared bool
	// Observations are what each source holds of the entry for the agent,
	// current or no longer, oldest first.
	Observations []Observation
}

// Observation is what one source holds of an entry for an agent: an
// instance's reports, or a person's declaration. Reported text is untrusted.
type Observation struct {
	// Source is report or declaration: Instance names the reporting
	// instance, and DeclaredBy the person who declared it.
	Source     string
	Instance   *uuid.UUID
	DeclaredBy *Person
	// Origin, Definition and Digest are what a report says of a tool and of
	// a model, empty for a declaration.
	Origin     string
	Definition string
	Digest     string
	FirstSeen  time.Time
	LastSeen   time.Time
	// Current tells whether the source's latest report or declaration still
	// holds the entry.
	Current bool
}

// entryRanks order the kinds of entries in a list of an agent's tooling, as
// ListAgentTooling ranks them.
var entryRanks = map[string]int32{"server": 1, "tool": 2, "model": 3}

// ToolingPosition is where a page of an agent's tooling starts: after the
// entry of this kind, key and ID.
type ToolingPosition struct {
	Type string
	Key  string
	ID   uuid.UUID
}

// AgentTooling returns a page of at most size entries of the agent's
// tooling, by kind (servers, tools, models) and key, after the position
// given, and whether more follow: those of the kind given, or of every kind,
// and only the enabled ones, only the others, or both.
func (c *Catalog) AgentTooling(ctx context.Context, agent uuid.UUID, entryType string, enabled *bool, after *ToolingPosition, size int) ([]AgentToolingEntry, bool, error) {
	limit, err := pageLimit(size)
	if err != nil {
		return nil, false, err
	}
	params := catalogdb.ListAgentToolingParams{AgentID: agent, Enabled: enabled, PageLimit: limit}
	if entryType != "" {
		if err := oneOf("entryType", entryType, entryTypes...); err != nil {
			return nil, false, err
		}
		params.EntryType = &entryType
	}
	if after != nil {
		rank, ok := entryRanks[after.Type]
		if !ok {
			return nil, false, refuse(Invalid, "a page's position names no kind of entry")
		}
		params.AfterRank, params.AfterKey, params.AfterID = &rank, &after.Key, &after.ID
	}
	q := catalogdb.New(c.db)
	if _, err := agentState(ctx, q, agent); err != nil {
		return nil, false, err
	}
	rows, err := q.ListAgentTooling(ctx, params)
	if err != nil {
		return nil, false, fmt.Errorf("listing the agent's tooling: %w", err)
	}
	rows, more := page(rows, size)
	entries := make([]AgentToolingEntry, len(rows))
	ids := make([]uuid.UUID, len(rows))
	byID := make(map[uuid.UUID]*AgentToolingEntry, len(rows))
	for i, row := range rows {
		entries[i] = AgentToolingEntry{
			Entry: EntryRef{Type: row.EntryType, ID: row.ID, Key: row.Key}, Status: row.Status, Enabled: row.Enabled,
			EnabledAt: row.EnabledAt, Request: row.RequestID, LastUsedAt: row.LastUsedAt, Declared: row.Declared,
			Observations: []Observation{},
		}
		ids[i] = row.ID
		byID[row.ID] = &entries[i]
	}
	if len(ids) == 0 {
		return entries, more, nil
	}
	observations, err := q.ObservationsOf(ctx, catalogdb.ObservationsOfParams{AgentID: agent, EntryIds: ids})
	if err != nil {
		return nil, false, fmt.Errorf("reading the agent's observations: %w", err)
	}
	for _, o := range observations {
		obs := Observation{
			Source: "report", Instance: o.InstanceID, Origin: value(o.Origin), Digest: value(o.Digest),
			FirstSeen: o.FirstSeenAt, LastSeen: o.LastSeenAt, Current: o.Current,
		}
		if o.DeclaredBy != nil {
			obs.Source = "declaration"
			obs.DeclaredBy = &Person{ID: *o.DeclaredBy, DisplayName: value(o.DeclarerName), Status: value(o.DeclarerStatus)}
		}
		if o.DefinitionSha256 != nil {
			obs.Definition = hex.EncodeToString(o.DefinitionSha256)
		}
		e := byID[o.EntryID]
		e.Observations = append(e.Observations, obs)
	}
	return entries, more, nil
}
