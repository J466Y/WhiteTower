package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/tooling"
)

// Declared tooling (plan P1-16, step 3; CAT-08; RFC-0002, section 10). The
// owners of an agent without an enforcement point, and operators, declare its
// tooling, so that the inventory is complete; nothing enforces it. A
// declaration never approves, enables or unblocks anything (CORE-10): what the
// catalog lacks becomes a discovered entry, as a report would make it, and
// waits for review. A declaration takes the shape and the limits of a report,
// replaces the one before it, whoever made it, and names the version it
// replaces (API-03).

// DeclaredServer is a declared MCP server, as a report names one.
type DeclaredServer struct {
	Reference string `json:"reference"`
	Transport string `json:"transport"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	Display   string `json:"display_form,omitempty"`
}

// DeclaredTool is a declared tool, as a report names one: an MCP tool names
// its server by its position in the declaration's servers, and a built-in
// tool its provider and type.
type DeclaredTool struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Server   *int   `json:"server,omitempty"`
	Provider string `json:"provider,omitempty"`
	Type     string `json:"type,omitempty"`
}

// DeclaredModel is a declared model.
type DeclaredModel struct {
	Provider string `json:"provider"`
	Endpoint string `json:"endpoint"`
	Name     string `json:"name"`
}

// Declaration is the tooling that people declared for an agent, as they
// declared it. Its text is untrusted, as a report's is.
type Declaration struct {
	Servers []DeclaredServer `json:"servers"`
	Tools   []DeclaredTool   `json:"tools"`
	Models  []DeclaredModel  `json:"models"`
	// DeclaredBy and DeclaredAt are nil for an agent that has no
	// declaration.
	DeclaredBy *Person    `json:"-"`
	DeclaredAt *time.Time `json:"-"`
	// Version is the declaration's version, which its ETag carries: 0 for an
	// agent that has none.
	Version int64 `json:"-"`
}

// DeclaredTooling returns the tooling declared for the agent, empty when it
// has none.
func (c *Catalog) DeclaredTooling(ctx context.Context, agent uuid.UUID) (*Declaration, error) {
	q := catalogdb.New(c.db)
	if _, err := agentState(ctx, q, agent); err != nil {
		return nil, err
	}
	return declarationOf(ctx, q, agent)
}

// DeclareTooling replaces the tooling declared for an agent below coverage C2
// (CAT-08), if it is still at the version the caller read, and returns the
// new declaration. Only a person declares: the agent's owners for their
// agents, and operators for any. The declaration is stored as the core
// redacts it, with the deployment's redaction rules, as a report is. What the
// catalog lacks becomes a discovered entry, which waits for review; the
// change of what is declared is recorded in tooling.observed events, which
// name the entries new to the catalog (the reviewer's decision 11 of
// 2026-11-30). A declaration whose new entries would leave more waiting for
// review than the agent's bound allows is refused, and records nothing
// (DC-10). A declaration that changes nothing keeps its version. Its
// transaction follows the order of the catalog's writers that
// lockAgentWrites describes.
func (c *Catalog) DeclareTooling(ctx context.Context, caller auth.Principal, agent uuid.UUID, version int64, d Declaration) (*Declaration, error) {
	actor, err := personOf(caller, "only a person declares the tooling of an agent")
	if err != nil {
		return nil, err
	}
	unredacted := d.report(agent)
	if err := unredacted.validate(); err != nil {
		return nil, err
	}
	q := catalogdb.New(c.db)
	if _, err := agentState(ctx, q, agent); err != nil {
		return nil, err
	}
	own, err := c.agents.IsOwner(ctx, agent, actor)
	if err != nil {
		return nil, err
	}
	if err := c.permits(ctx, caller, authz.PermissionToolingDeclare, own); err != nil {
		return nil, err
	}
	// The level cannot be locked, since it follows from decisions over time,
	// so it is read once, before the transaction (the reviewer's decision 13).
	level, err := c.agents.Coverage(ctx, agent)
	if err != nil {
		return nil, err
	}
	if level != inventory.C0 && level != inventory.C1 {
		return nil, refuse(Conflict, "the agent is at coverage %s: its enforcement points report its tooling, and only an agent below C2 has its tooling declared", level)
	}
	rules, err := readRedactionRules(ctx, q, false)
	if err != nil {
		return nil, err
	}
	redacted, err := d.redact(rules.Rules)
	if err != nil {
		return nil, err
	}
	report := redacted.report(agent)
	doc, err := json.Marshal(redacted)
	if err != nil {
		return nil, fmt.Errorf("encoding the declaration: %w", err)
	}
	current, err := declarationOf(ctx, q, agent)
	if err != nil {
		return nil, err
	}
	if current.Version != version {
		return nil, refuse(Stale, "the declared tooling changed since you read it: read it again, then retry")
	}
	if same, err := current.encodes(doc); err != nil || same {
		return current, err
	}
	// What the declaration would bring, beyond the agent's bound, is refused
	// before any lock, and again under the declaration's lock, since a
	// concurrent declaration may have brought entries since.
	bound, err := pendingBound(ctx, q)
	if err != nil {
		return nil, err
	}
	adding, err := newEntries(ctx, q, report)
	if err != nil {
		return nil, err
	}
	waiting, err := waitingFrom(ctx, q, agent)
	if err != nil {
		return nil, err
	}
	if err := beyond(bound, waiting.plus(adding), adding); err != nil {
		return nil, err
	}
	err = c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		now := c.clk.Now().UTC()
		locked, err := readRedactionRules(ctx, q, true)
		if err != nil {
			return err
		}
		report, doc := report, doc
		if locked.version != rules.version {
			if report, doc, err = d.redactedWith(agent, locked.Rules); err != nil {
				return err
			}
		}
		if err := lockAgentWrites(ctx, q, agent); err != nil {
			return err
		}
		if err := replaceDeclaration(ctx, q, agent, version, actor, doc, now); err != nil {
			return err
		}
		previous, err := q.DeclaredEntries(ctx, agent)
		if err != nil {
			return fmt.Errorf("reading the agent's declared entries: %w", err)
		}
		r, err := record(ctx, q, report, now, nil, false)
		if err != nil {
			return err
		}
		total, err := waitingFrom(ctx, q, agent)
		if err != nil {
			return err
		}
		added := pending{servers: int64(r.recorded.Servers), tools: int64(r.recorded.Tools), models: int64(r.recorded.Models)}
		if err := beyond(bound, total, added); err != nil {
			return err
		}
		if err := observeDeclared(ctx, q, agent, actor, r.named, now); err != nil {
			return err
		}
		held := make([]heldEntry, len(previous))
		for i, p := range previous {
			held[i] = heldEntry{p.ServerID, p.ToolID, p.ModelID}
		}
		changes, err := changesOf(ctx, q, held, r.named)
		if err != nil {
			return err
		}
		// A declaration that changes only its text records one event with
		// both lists empty, since it changes state.
		if len(changes) == 0 {
			changes = []change{}
		}
		return c.recordObserved(ctx, tx, agent, map[string]any{"declaration_version": version + 1, "actor": toolingActor(caller)}, changes)
	})
	if err != nil {
		return nil, err
	}
	return declarationOf(ctx, catalogdb.New(c.db), agent)
}

// redactedWith returns the declaration redacted with the rules given, as a
// report about the agent and as the database stores it.
func (d *Declaration) redactedWith(agent uuid.UUID, rules tooling.Rules) (Report, []byte, error) {
	redacted, err := d.redact(rules)
	if err != nil {
		return Report{}, nil, err
	}
	doc, err := json.Marshal(redacted)
	if err != nil {
		return Report{}, nil, fmt.Errorf("encoding the declaration: %w", err)
	}
	return redacted.report(agent), doc, nil
}

// report returns the declaration as a report about the agent, which a
// report's rules check and record. A declared tool's origin follows from its
// kind (the maintainer's decision 2 of 2026-11-17): a built-in tool's is the
// provider, and any other's the agent; nothing records it.
func (d *Declaration) report(agent uuid.UUID) Report {
	r := Report{Agent: agent}
	for _, s := range d.Servers {
		r.Servers = append(r.Servers, ReportedServer{
			Reference: s.Reference, Transport: s.Transport, Origin: "agent", Name: s.Name, Version: s.Version, Display: s.Display,
		})
	}
	for _, t := range d.Tools {
		origin := "agent"
		if t.Kind == "builtin" {
			origin = "provider"
		}
		r.Tools = append(r.Tools, ReportedTool{Kind: t.Kind, Origin: origin, Server: t.Server, Provider: t.Provider, Type: t.Type, Name: t.Name})
	}
	for _, m := range d.Models {
		r.Models = append(r.Models, ReportedModel{Provider: m.Provider, Endpoint: m.Endpoint, Name: m.Name})
	}
	return r
}

// document returns the declaration as the database stores it, with empty
// lists rather than none.
func (d *Declaration) document() Declaration {
	return Declaration{
		Servers: nonNil(d.Servers), Tools: nonNil(d.Tools), Models: nonNil(d.Models),
	}
}

// encodes reports whether the declaration's document encodes as doc does.
func (d *Declaration) encodes(doc []byte) (bool, error) {
	mine, err := json.Marshal(d.document())
	if err != nil {
		return false, fmt.Errorf("encoding the declaration: %w", err)
	}
	return bytes.Equal(mine, doc), nil
}

// declarationOf reads the agent's declaration, empty when it has none.
func declarationOf(ctx context.Context, q *catalogdb.Queries, agent uuid.UUID) (*Declaration, error) {
	row, err := q.GetDeclaration(ctx, agent)
	if errors.Is(err, pgx.ErrNoRows) {
		return &Declaration{Servers: []DeclaredServer{}, Tools: []DeclaredTool{}, Models: []DeclaredModel{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the agent's declared tooling: %w", err)
	}
	var d Declaration
	if err := json.Unmarshal(row.Declaration, &d); err != nil {
		return nil, fmt.Errorf("decoding the agent's declared tooling: %w", err)
	}
	d = d.document()
	d.DeclaredBy = &Person{ID: row.DeclaredBy, DisplayName: row.DisplayName, Status: row.Status}
	d.DeclaredAt, d.Version = &row.DeclaredAt, row.Version
	return &d, nil
}

// replaceDeclaration writes the agent's new declaration, if its declaration
// is still at the version given, under the declaration's row lock.
func replaceDeclaration(ctx context.Context, q *catalogdb.Queries, agent uuid.UUID, version int64, actor uuid.UUID, doc []byte, now time.Time) error {
	stale := refuse(Stale, "the declared tooling changed since you read it: read it again, then retry")
	if version == 0 {
		n, err := q.InsertDeclaration(ctx, catalogdb.InsertDeclarationParams{AgentID: agent, Declaration: doc, DeclaredBy: actor, DeclaredAt: now})
		if err != nil {
			return fmt.Errorf("recording the declaration: %w", err)
		}
		if n == 0 {
			return stale
		}
		return nil
	}
	locked, err := q.LockDeclaration(ctx, agent)
	if err != nil {
		return fmt.Errorf("locking the declaration: %w", err)
	}
	if locked.Version != version {
		return stale
	}
	if err := q.UpdateDeclaration(ctx, catalogdb.UpdateDeclarationParams{AgentID: agent, Declaration: doc, DeclaredBy: actor, DeclaredAt: now}); err != nil {
		return fmt.Errorf("recording the declaration: %w", err)
	}
	return nil
}

// observeDeclared records the entries that the person declared for the agent,
// in the order of their IDs, and marks as no longer declared every other
// entry of a declaration before it.
func observeDeclared(ctx context.Context, q *catalogdb.Queries, agent, actor uuid.UUID, named []namedEntry, now time.Time) error {
	sorted := slices.SortedFunc(slices.Values(named), func(a, b namedEntry) int { return bytes.Compare(a.id[:], b.id[:]) })
	observed := catalogdb.ObserveDeclaredParams{AgentID: agent, DeclaredBy: actor, SeenAt: now}
	for _, e := range sorted {
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("generating an observation's ID: %w", err)
		}
		observed.Ids, observed.Kinds, observed.EntryIds = append(observed.Ids, id), append(observed.Kinds, e.Type), append(observed.EntryIds, e.id)
	}
	if err := q.EndDeclaredObservations(ctx, catalogdb.EndDeclaredObservationsParams{
		EndedAt: &now, AgentID: agent, DeclaredBy: &actor, EntryIds: nonNil(observed.EntryIds),
	}); err != nil {
		return fmt.Errorf("marking what is no longer declared: %w", err)
	}
	if len(sorted) == 0 {
		return nil
	}
	if err := q.ObserveDeclared(ctx, observed); err != nil {
		return fmt.Errorf("recording what is declared: %w", err)
	}
	return nil
}

// change is an entry that a declaration added to or removed from what is
// declared for the agent.
type change struct {
	observedEntry
	removed bool
}

// changesOf returns what a source's new report or declaration adds to what it
// held before, in its order, and what it removes, by kind and key.
func changesOf(ctx context.Context, q *catalogdb.Queries, previous []heldEntry, named []namedEntry) ([]change, error) {
	before := map[uuid.UUID]bool{}
	for _, p := range previous {
		before[p.id()] = true
	}
	now := map[uuid.UUID]bool{}
	var changes []change
	for _, e := range named {
		now[e.id] = true
		if !before[e.id] {
			changes = append(changes, change{observedEntry: e.observedEntry})
		}
	}
	var servers, tools, models []uuid.UUID
	for _, p := range previous {
		switch {
		case now[p.id()]:
		case p.server != nil:
			servers = append(servers, *p.server)
		case p.tool != nil:
			tools = append(tools, *p.tool)
		default:
			models = append(models, *p.model)
		}
	}
	if len(servers) > 0 {
		rows, err := q.ServerEntries(ctx, servers)
		if err != nil {
			return nil, fmt.Errorf("reading the servers no longer declared: %w", err)
		}
		for _, s := range rows {
			changes = append(changes, change{observedEntry: observedEntry{Type: "server", Key: s.Key, ReferenceSHA256: sha256Hex(s.Reference)}, removed: true})
		}
	}
	_, removed, err := entryRefs(ctx, q, tools, models)
	if err != nil {
		return nil, err
	}
	for _, e := range removed {
		changes = append(changes, change{observedEntry: observedEntry{Type: e.Type, Key: e.Key, ReferenceSHA256: e.ReferenceSHA256}, removed: true})
	}
	return changes, nil
}

// recordObserved records a change of what a source holds for the agent, with
// the entries that it adds and removes, in as many tooling.observed events as
// eventChunks makes, each with the members of its source given: the
// reporting instance and the system, or the declaration's version and the
// person who declared it. Changes that are empty but not nil record one
// event with both lists empty.
func (c *Catalog) recordObserved(ctx context.Context, tx *db.Tx, agent uuid.UUID, source map[string]any, changes []change) error {
	chunks, err := eventChunks(changes)
	if err != nil {
		return err
	}
	if len(chunks) == 0 && changes != nil {
		chunks = [][]change{nil}
	}
	for _, chunk := range chunks {
		added, removed := []observedEntry{}, []observedEntry{}
		for _, ch := range chunk {
			if ch.removed {
				removed = append(removed, ch.observedEntry)
			} else {
				added = append(added, ch.observedEntry)
			}
		}
		data := map[string]any{"added": added, "removed": removed}
		for k, v := range source {
			data[k] = v
		}
		if err := c.writer.Record(ctx, tx, audit.Event{Type: "whitetower.tooling.observed.v1", Subject: agent.String(), Data: data}); err != nil {
			return fmt.Errorf("recording the tooling observed: %w", err)
		}
	}
	return nil
}

// firstID returns the first of its arguments that is not nil.
func firstID(ids ...*uuid.UUID) *uuid.UUID {
	for _, id := range ids {
		if id != nil {
			return id
		}
	}
	return nil
}
