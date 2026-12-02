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

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/jobs"
	"github.com/J466Y/WhiteTower/internal/tooling"
)

// The deployment's redaction rules applied again to what the catalog holds
// (CORE-11; plan P1-16, step 4; the reviewer's decisions 7 and 8 of
// 2026-12-02). When the setting catalog.redaction_rules changes, a job
// applies the new rules to every reference the catalog holds, and to the
// documents of declarations. An entry whose reference changes keeps its
// status. Entries that become one are merged into a discovered entry,
// enabled for no agent: the discovered one among them, or a new one when
// all of them were approved. A merged entry stays as history, with its key
// reserved, and is never approved, declined or enabled; the tools of a
// merged server merge, by name, into those of the server it became. So a
// merge never approves or enables anything.
//
// The job runs on one replica at a time, every minute. It changes only the
// entries whose reference, display form or flags the rules change, each
// change in a transaction of its own that writes at most 100 entries, every
// one locked in the order of their IDs, FOR NO KEY UPDATE: a reference is
// no key column, so the job never blocks the foreign keys of rows that a
// writer inserts under the governance version counter. A change of the rules
// during a pass starts the pass again, and the job records the version it
// applied only once a pass ends. Every state between two transactions
// denies: what is merged is out of the catalog's reads, the review queue,
// the bound and requests, and a tool of a merged server is refused until it
// merges.
//
// Redaction works on the stored text, which earlier redaction may have
// changed: a value that a flag named in a new rule names, after an argument
// that an earlier redaction replaced, is no longer known to follow a flag,
// and stays. A report, which carries the configuration as given, is
// redacted from its original text.

// The job and its sizes.
const (
	redactionJob = "catalog-redaction"
	// redactionEvery is how often the job looks for a new version of the
	// rules.
	redactionEvery = time.Minute
	// redactionPage is how many entries the job reads at a time.
	redactionPage int32 = 500
	// mergedToolsBatch is how many tools of merged servers one transaction
	// merges: with the tools it adds to the servers they became, at most
	// 100 entries.
	mergedToolsBatch int32 = 50
	// maxPassRestarts bounds how often a run starts a pass again when the
	// rules keep changing; the next run goes on.
	maxPassRestarts = 3
)

// errRulesChanged stops a pass whose rules changed under it.
var errRulesChanged = errors.New("the setting catalog.redaction_rules changed during the pass")

// RedactionJob returns the background job that applies the deployment's
// redaction rules again to what the catalog holds when they change, which
// one replica runs at a time.
func (c *Catalog) RedactionJob() jobs.Job {
	return jobs.Job{Name: redactionJob, Schedule: jobs.Every(redactionEvery), Run: c.redactAgain}
}

// redactAgain applies the rules, when their version is newer than the one
// the job applied last, and then records that version.
func (c *Catalog) redactAgain(ctx context.Context) error {
	q := catalogdb.New(c.db)
	applied, err := q.ReadUpTo(ctx, redactionJob)
	if err != nil {
		return fmt.Errorf("reading the version of the rules applied: %w", err)
	}
	for restarts := 0; ; restarts++ {
		rules, err := readRedactionRules(ctx, q, false)
		if err != nil {
			return err
		}
		if rules.version <= applied {
			return nil
		}
		err = c.applyRules(ctx, rules)
		switch {
		case errors.Is(err, errRulesChanged) && restarts < maxPassRestarts:
			continue
		case err != nil:
			return err
		}
		return c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
			if err := catalogdb.New(tx).SetReadUpTo(ctx, catalogdb.SetReadUpToParams{Name: redactionJob, ReadUpTo: &rules.version}); err != nil {
				return fmt.Errorf("recording the version of the rules applied: %w", err)
			}
			return nil
		})
	}
}

// applyRules makes one pass of the rules over the catalog: servers, the
// tools of merged servers, models, and declarations.
func (c *Catalog) applyRules(ctx context.Context, rules redactionRules) error {
	for _, step := range []func(context.Context, redactionRules) error{
		c.redactServers, c.mergeToolsOfMergedServers, c.redactModels, c.redactDeclarations,
	} {
		if err := step(ctx, rules); err != nil {
			return err
		}
	}
	return nil
}

// redactedEntry is an entry of a catalog.redacted event: by key and by the
// SHA-256 of its reference, before and after, never by a reference in clear
// (NFR-20).
type redactedEntry struct {
	Type                    string `json:"type"`
	Key                     string `json:"key"`
	ReferenceSHA256         string `json:"reference_sha256"`
	PreviousReferenceSHA256 string `json:"previous_reference_sha256,omitempty"`
	MergedInto              string `json:"merged_into,omitempty"`
	Discovered              bool   `json:"discovered,omitempty"`
}

// change runs one change of the pass in a transaction of its own, unless the
// rules changed since the pass read them, and records what it changed in
// catalog.redacted events, with the system as their actor.
func (c *Catalog) change(ctx context.Context, rules redactionRules, fn func(context.Context, *catalogdb.Queries) ([]redactedEntry, error)) error {
	return c.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		current, err := q.Setting(ctx, settingRedactionRules)
		if err != nil {
			return fmt.Errorf("reading the setting %s: %w", settingRedactionRules, err)
		}
		if current.Version != rules.version {
			return errRulesChanged
		}
		entries, err := fn(ctx, q)
		if err != nil {
			return err
		}
		chunks, err := eventChunks(entries)
		if err != nil {
			return err
		}
		for _, chunk := range chunks {
			if err := c.writer.Record(ctx, tx, audit.Event{Type: "whitetower.catalog.redacted.v1", Data: map[string]any{
				"rules_version": rules.version, "entries": chunk, "actor": map[string]any{"type": "system"},
			}}); err != nil {
				return fmt.Errorf("recording the entries redacted again: %w", err)
			}
		}
		return nil
	})
}

// redactServers applies the rules to every server, a page at a time, and
// changes those whose reference, display form or flags they change.
func (c *Catalog) redactServers(ctx context.Context, rules redactionRules) error {
	after := uuid.Nil
	for {
		rows, err := catalogdb.New(c.db).ServersFrom(ctx, catalogdb.ServersFromParams{After: after, PageLimit: redactionPage})
		if err != nil {
			return fmt.Errorf("reading the servers: %w", err)
		}
		for _, row := range rows {
			ref, display, ok := c.redactedServer(ctx, row.ID, row.Reference, rules)
			if !ok || ref == row.Reference && value(row.DisplayForm) == display && slices.Equal(row.Flags, serverFlags(ref)) {
				continue
			}
			if err := c.change(ctx, rules, func(ctx context.Context, q *catalogdb.Queries) ([]redactedEntry, error) {
				return c.redactServerEntry(ctx, q, rules, row.ID)
			}); err != nil {
				return err
			}
		}
		if len(rows) < int(redactionPage) {
			return nil
		}
		after = rows[len(rows)-1].ID
	}
}

// redactedServer returns a stored server's reference and display form as
// the rules leave them, or false when the rules make the reference
// unreadable or longer than its limit, which leaves the entry as it is: a
// reference stored was read and kept within its limit once, and only a
// redacted segment shorter than <redacted> can lengthen it.
func (c *Catalog) redactedServer(ctx context.Context, id uuid.UUID, reference string, rules redactionRules) (string, string, bool) {
	ref, display, err := redactServer(reference, rules.Rules)
	if err != nil || len(ref) > maxReference {
		c.logger.WarnContext(ctx, "the redaction rules make a server's reference unreadable or too long, which the catalog keeps as it is",
			"server_id", id.String())
		return "", "", false
	}
	return ref, display, true
}

// redactServerEntry applies the rules to one server, under its lock: it
// rewrites the server's reference, display form and flags, or merges it with
// the server that holds the reference it becomes.
func (c *Catalog) redactServerEntry(ctx context.Context, q *catalogdb.Queries, rules redactionRules, id uuid.UUID) ([]redactedEntry, error) {
	unlocked, err := q.ServerForReview(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("reading a server: %w", err)
	}
	ref, display, ok := c.redactedServer(ctx, id, unlocked.Reference, rules)
	if !ok {
		return nil, nil
	}
	ids := []uuid.UUID{id}
	var holder *catalogdb.WhitetowerCatalogServer
	if unlocked.MergedInto == nil && ref != unlocked.Reference {
		live, err := q.LiveServersWithReference(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("reading the server that holds a reference: %w", err)
		}
		if len(live) == 1 {
			holder = &live[0]
			ids = append(ids, holder.ID)
		}
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	locked, err := q.LockServers(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("locking servers: %w", err)
	}
	byID := map[uuid.UUID]catalogdb.WhitetowerCatalogServer{}
	for _, s := range locked {
		byID[s.ID] = s
	}
	row := byID[id]
	if row.Reference != unlocked.Reference || (row.MergedInto == nil) != (unlocked.MergedInto == nil) {
		return nil, fmt.Errorf("server %s changed while the redaction rules were applied again to it", id)
	}
	flags := serverFlags(ref)
	entry := redactedEntry{Type: "server", Key: row.Key, ReferenceSHA256: sha256Hex(ref)}
	if ref != row.Reference {
		entry.PreviousReferenceSHA256 = sha256Hex(row.Reference)
	}
	if holder == nil {
		if err := q.RewriteServer(ctx, catalogdb.RewriteServerParams{ID: id, Reference: ref, DisplayForm: nonEmpty(display), Flags: flags}); err != nil {
			return nil, fmt.Errorf("rewriting a server's reference: %w", err)
		}
		return []redactedEntry{entry}, nil
	}
	other, ok := byID[holder.ID]
	if !ok || other.MergedInto != nil || other.Reference != ref {
		return nil, fmt.Errorf("server %s changed while another merged into it", holder.ID)
	}
	return c.mergeServers(ctx, q, row, other, ref, display, flags, entry)
}

// mergeServers merges a server whose reference becomes ref with the server
// that holds ref already, into a discovered server: the other if it is
// discovered, else this one if it is, else a new one, added with a free key,
// when both were approved.
func (c *Catalog) mergeServers(ctx context.Context, q *catalogdb.Queries, row, other catalogdb.WhitetowerCatalogServer, ref, display string,
	flags []string, entry redactedEntry,
) ([]redactedEntry, error) {
	now := c.clk.Now().UTC()
	merge := func(into uuid.UUID, ids ...uuid.UUID) error {
		if err := q.MergeServers(ctx, catalogdb.MergeServersParams{
			MergedInto: into, MergedAt: now, Reference: ref, DisplayForm: nonEmpty(display), Flags: flags, Ids: ids,
		}); err != nil {
			return fmt.Errorf("merging servers: %w", err)
		}
		return nil
	}
	held := redactedEntry{Type: "server", Key: other.Key, ReferenceSHA256: sha256Hex(ref)}
	var survivor uuid.UUID
	var entries []redactedEntry
	waits := false
	switch {
	case other.Status == "discovered":
		if err := merge(other.ID, row.ID); err != nil {
			return nil, err
		}
		entry.MergedInto, survivor, waits = other.Key, other.ID, other.DeclinedAt == nil
		entries = []redactedEntry{entry}
	case row.Status == "discovered":
		if err := merge(row.ID, other.ID); err != nil {
			return nil, err
		}
		if err := q.RewriteServer(ctx, catalogdb.RewriteServerParams{ID: row.ID, Reference: ref, DisplayForm: nonEmpty(display), Flags: flags}); err != nil {
			return nil, fmt.Errorf("rewriting a server's reference: %w", err)
		}
		held.MergedInto, survivor, waits = row.Key, row.ID, row.DeclinedAt == nil
		entries = []redactedEntry{held, entry}
	default:
		id, err := uuid.NewV7()
		if err != nil {
			return nil, fmt.Errorf("generating a server's ID: %w", err)
		}
		if err := merge(id, row.ID, other.ID); err != nil {
			return nil, err
		}
		older := row
		if other.FirstSeenAt.Before(row.FirstSeenAt) {
			older = other
		}
		r := &recording{q: q, agent: older.FirstAgentID, now: now}
		added, ok, err := r.addServer(ctx, ReportedServer{
			Reference: ref, Transport: older.Transport, Name: value(older.AnnouncedName), Version: value(older.AnnouncedVersion), Display: display,
		}, id)
		switch {
		case err != nil:
			return nil, err
		case !ok:
			return nil, fmt.Errorf("another server took the reference of a merge")
		}
		entry.MergedInto, held.MergedInto, survivor, waits = added.key, added.key, id, true
		entries = []redactedEntry{entry, held, {Type: "server", Key: added.key, ReferenceSHA256: sha256Hex(ref), Discovered: true}}
	}
	return entries, settleMerged(ctx, q, now, subjectServer, survivor, waits, row.ID, other.ID)
}

// settleMerged takes the review items of merged entries out of every inbox,
// and puts one in the advisory committee's for the entry they became when it
// waits for review.
func settleMerged(ctx context.Context, q *catalogdb.Queries, now time.Time, subject string, survivor uuid.UUID, waits bool, merged ...uuid.UUID) error {
	items := reviewItems{}
	items.add(subject, merged...)
	if err := items.settle(ctx, q, now); err != nil {
		return err
	}
	if !waits {
		return nil
	}
	return reviewItems{survivor: subject}.put(ctx, q, now)
}

// mergeToolsOfMergedServers merges the tools of merged servers, a batch at
// a time, each into the tool of its name of the server that its server
// became, which a new discovered tool is when that server has none.
func (c *Catalog) mergeToolsOfMergedServers(ctx context.Context, rules redactionRules) error {
	for {
		var n int
		err := c.change(ctx, rules, func(ctx context.Context, q *catalogdb.Queries) ([]redactedEntry, error) {
			rows, err := q.ToolsOfMergedServers(ctx, mergedToolsBatch)
			if err != nil {
				return nil, fmt.Errorf("reading the tools of merged servers: %w", err)
			}
			n = len(rows)
			return c.mergeTools(ctx, q, rows)
		})
		if err != nil || n < int(mergedToolsBatch) {
			return err
		}
	}
}

// mergeTools merges tools of merged servers into the tools of their names of
// the servers that their servers became.
func (c *Catalog) mergeTools(ctx context.Context, q *catalogdb.Queries, rows []catalogdb.ToolsOfMergedServersRow) ([]redactedEntry, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	now := c.clk.Now().UTC()
	type target struct {
		server catalogdb.ServerItBecameRow
		name   string
	}
	survivors := map[uuid.UUID]catalogdb.ServerItBecameRow{}
	into := map[target]uuid.UUID{}
	keys := map[uuid.UUID]string{}
	for _, row := range rows {
		if _, ok := survivors[*row.ServerID]; !ok {
			s, err := q.ServerItBecame(ctx, *row.ServerID)
			if err != nil {
				return nil, fmt.Errorf("reading the server that a merged server became: %w", err)
			}
			survivors[*row.ServerID] = s
			names := []string{}
			for _, r := range rows {
				if *r.ServerID == *row.ServerID {
					names = append(names, r.Name)
				}
			}
			live, err := q.LiveToolsOfServer(ctx, catalogdb.LiveToolsOfServerParams{ServerID: &s.ID, Names: names})
			if err != nil {
				return nil, fmt.Errorf("reading the tools of a server: %w", err)
			}
			for _, l := range live {
				into[target{s, l.Name}] = l.ID
				keys[l.ID] = mcpToolKey(s.Key, l.Name)
			}
		}
	}
	// The tools that merge, and those they merge into, are locked first, in
	// the order of their IDs; then the tools that the servers lack are added.
	var lock []uuid.UUID
	for _, row := range rows {
		lock = append(lock, row.ID)
		if id, ok := into[target{survivors[*row.ServerID], row.Name}]; ok {
			lock = append(lock, id)
		}
	}
	slices.SortFunc(lock, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	if _, err := q.LockToolsForReview(ctx, slices.Compact(lock)); err != nil {
		return nil, fmt.Errorf("locking tools: %w", err)
	}
	add := catalogdb.InsertToolsParams{SeenAt: now}
	var entries []redactedEntry
	added := reviewItems{}
	for _, row := range rows {
		t := target{survivors[*row.ServerID], row.Name}
		if _, ok := into[t]; ok {
			continue
		}
		id, err := uuid.NewV7()
		if err != nil {
			return nil, fmt.Errorf("generating a tool's ID: %w", err)
		}
		into[t], keys[id] = id, mcpToolKey(t.server.Key, t.name)
		add.Ids, add.Keys, add.Kinds, add.Names = append(add.Ids, id), append(add.Keys, keys[id]), append(add.Kinds, "mcp"), append(add.Names, t.name)
		add.ServerIds, add.AgentIds = append(add.ServerIds, t.server.ID), append(add.AgentIds, uuid.Nil)
		add.Providers, add.Types, add.FirstAgentIds = append(add.Providers, ""), append(add.Types, ""), append(add.FirstAgentIds, row.FirstAgentID)
		added.add(subjectTool, id)
		ref, err := canonicalJSON(map[string]string{"name": t.name, "server": t.server.Reference})
		if err != nil {
			return nil, err
		}
		entries = append(entries, redactedEntry{Type: "tool", Key: keys[id], ReferenceSHA256: sha256Hex(ref), Discovered: true})
	}
	if len(add.Ids) > 0 {
		inserted, err := q.InsertTools(ctx, add)
		if err != nil {
			return nil, fmt.Errorf("adding the tools of the servers that merged servers became: %w", err)
		}
		if len(inserted) != len(add.Ids) {
			return nil, fmt.Errorf("a tool took the key of a tool that a merge adds")
		}
	}
	merge := catalogdb.MergeToolsParams{MergedAt: now}
	merged := reviewItems{}
	for _, row := range rows {
		t := target{survivors[*row.ServerID], row.Name}
		merge.Ids, merge.IntoIds = append(merge.Ids, row.ID), append(merge.IntoIds, into[t])
		merged.add(subjectTool, row.ID)
		ref, err := canonicalJSON(map[string]string{"name": t.name, "server": t.server.Reference})
		if err != nil {
			return nil, err
		}
		entries = append(entries, redactedEntry{Type: "tool", Key: row.Key, ReferenceSHA256: sha256Hex(ref), MergedInto: keys[into[t]]})
	}
	if err := q.MergeTools(ctx, merge); err != nil {
		return nil, fmt.Errorf("merging tools: %w", err)
	}
	if err := merged.settle(ctx, q, now); err != nil {
		return nil, err
	}
	return entries, added.put(ctx, q, now)
}

// redactModels applies the rules to every model, a page at a time, and
// changes those whose endpoint or flags they change.
func (c *Catalog) redactModels(ctx context.Context, rules redactionRules) error {
	after := uuid.Nil
	for {
		rows, err := catalogdb.New(c.db).ModelsFrom(ctx, catalogdb.ModelsFromParams{After: after, PageLimit: redactionPage})
		if err != nil {
			return fmt.Errorf("reading the models: %w", err)
		}
		for _, row := range rows {
			endpoint, ok := c.redactedEndpoint(ctx, row.ID, row.Endpoint, rules)
			if !ok || endpoint == row.Endpoint && slices.Equal(row.Flags, modelFlags(endpoint)) {
				continue
			}
			if err := c.change(ctx, rules, func(ctx context.Context, q *catalogdb.Queries) ([]redactedEntry, error) {
				return c.redactModelEntry(ctx, q, rules, row.ID)
			}); err != nil {
				return err
			}
		}
		if len(rows) < int(redactionPage) {
			return nil
		}
		after = rows[len(rows)-1].ID
	}
}

// redactedEndpoint returns a stored model's endpoint as the rules leave it,
// or false when they make it unreadable or longer than its limit, which
// leaves the entry as it is.
func (c *Catalog) redactedEndpoint(ctx context.Context, id uuid.UUID, endpoint string, rules redactionRules) (string, bool) {
	redacted, err := tooling.NormalizedURL(endpoint, rules.Rules)
	if err != nil || len(redacted) > maxReference {
		c.logger.WarnContext(ctx, "the redaction rules make a model's endpoint unreadable or too long, which the catalog keeps as it is",
			"model_id", id.String())
		return "", false
	}
	return redacted, true
}

// redactModelEntry applies the rules to one model, under its lock: it
// rewrites the model's endpoint and flags, or merges it with the model that
// holds the reference it becomes.
func (c *Catalog) redactModelEntry(ctx context.Context, q *catalogdb.Queries, rules redactionRules, id uuid.UUID) ([]redactedEntry, error) {
	models, err := q.ModelsForReview(ctx, []uuid.UUID{id})
	if err != nil || len(models) == 0 {
		return nil, err
	}
	unlocked := models[0]
	endpoint, ok := c.redactedEndpoint(ctx, id, unlocked.Endpoint, rules)
	if !ok {
		return nil, nil
	}
	ids := []uuid.UUID{id}
	var holder *catalogdb.WhitetowerCatalogModel
	if unlocked.MergedInto == nil && endpoint != unlocked.Endpoint {
		live, err := q.LiveModelsWith(ctx, catalogdb.LiveModelsWithParams{Provider: unlocked.Provider, Endpoint: endpoint, Name: unlocked.Name})
		if err != nil {
			return nil, fmt.Errorf("reading the model that holds a reference: %w", err)
		}
		if len(live) == 1 {
			holder = &live[0]
			ids = append(ids, holder.ID)
		}
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	locked, err := q.LockModels(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("locking models: %w", err)
	}
	byID := map[uuid.UUID]catalogdb.WhitetowerCatalogModel{}
	for _, m := range locked {
		byID[m.ID] = m
	}
	row := byID[id]
	if row.Endpoint != unlocked.Endpoint || (row.MergedInto == nil) != (unlocked.MergedInto == nil) {
		return nil, fmt.Errorf("model %s changed while the redaction rules were applied again to it", id)
	}
	e := &modelEntry{identity: modelIdentity{provider: row.Provider, endpoint: endpoint, name: row.Name}}
	ref, err := e.reference()
	if err != nil {
		return nil, err
	}
	previous, err := modelReference(row)
	if err != nil {
		return nil, err
	}
	flags := modelFlags(endpoint)
	entry := redactedEntry{Type: "model", Key: row.Key, ReferenceSHA256: sha256Hex(ref)}
	if ref != previous {
		entry.PreviousReferenceSHA256 = sha256Hex(previous)
	}
	if holder == nil {
		if err := q.RewriteModel(ctx, catalogdb.RewriteModelParams{ID: id, Endpoint: endpoint, Flags: flags}); err != nil {
			return nil, fmt.Errorf("rewriting a model's endpoint: %w", err)
		}
		return []redactedEntry{entry}, nil
	}
	other, ok := byID[holder.ID]
	if !ok || other.MergedInto != nil || other.Endpoint != endpoint {
		return nil, fmt.Errorf("model %s changed while another merged into it", holder.ID)
	}
	now := c.clk.Now().UTC()
	merge := func(into uuid.UUID, ids ...uuid.UUID) error {
		if err := q.MergeModels(ctx, catalogdb.MergeModelsParams{MergedInto: into, MergedAt: now, Endpoint: endpoint, Flags: flags, Ids: ids}); err != nil {
			return fmt.Errorf("merging models: %w", err)
		}
		return nil
	}
	held := redactedEntry{Type: "model", Key: other.Key, ReferenceSHA256: sha256Hex(ref)}
	var survivor uuid.UUID
	var entries []redactedEntry
	waits := false
	switch {
	case other.Status == "discovered":
		if err := merge(other.ID, row.ID); err != nil {
			return nil, err
		}
		entry.MergedInto, survivor, waits = other.Key, other.ID, other.DeclinedAt == nil
		entries = []redactedEntry{entry}
	case row.Status == "discovered":
		if err := merge(row.ID, other.ID); err != nil {
			return nil, err
		}
		if err := q.RewriteModel(ctx, catalogdb.RewriteModelParams{ID: row.ID, Endpoint: endpoint, Flags: flags}); err != nil {
			return nil, fmt.Errorf("rewriting a model's endpoint: %w", err)
		}
		held.MergedInto, survivor, waits = row.Key, row.ID, row.DeclinedAt == nil
		entries = []redactedEntry{held, entry}
	default:
		id, err := uuid.NewV7()
		if err != nil {
			return nil, fmt.Errorf("generating a model's ID: %w", err)
		}
		if err := merge(id, row.ID, other.ID); err != nil {
			return nil, err
		}
		older := row
		if other.FirstSeenAt.Before(row.FirstSeenAt) {
			older = other
		}
		r := &recording{q: q, agent: older.FirstAgentID, now: now}
		ok, err := r.addModel(ctx, e, map[modelIdentity]*modelEntry{e.identity: e}, id)
		switch {
		case err != nil:
			return nil, err
		case !ok:
			return nil, fmt.Errorf("another model took the reference of a merge")
		}
		entry.MergedInto, held.MergedInto, survivor, waits = e.key, e.key, id, true
		entries = []redactedEntry{entry, held, {Type: "model", Key: e.key, ReferenceSHA256: sha256Hex(ref), Discovered: true}}
	}
	return entries, settleMerged(ctx, q, now, subjectModel, survivor, waits, row.ID, other.ID)
}

// redactDeclarations applies the rules to the document of every declaration,
// a page at a time. A document redacted again keeps its version: what it
// declares is the same, less what the rules name, and the entries it names
// are redacted again, and recorded, as every entry is.
func (c *Catalog) redactDeclarations(ctx context.Context, rules redactionRules) error {
	after := uuid.Nil
	for {
		rows, err := catalogdb.New(c.db).DeclarationsFrom(ctx, catalogdb.DeclarationsFromParams{After: after, PageLimit: redactionPage})
		if err != nil {
			return fmt.Errorf("reading the declarations: %w", err)
		}
		for _, row := range rows {
			doc, changed, err := c.redactedDeclaration(ctx, row.AgentID, row.Declaration, rules)
			if err != nil {
				return err
			}
			if !changed {
				continue
			}
			if err := c.change(ctx, rules, func(ctx context.Context, q *catalogdb.Queries) ([]redactedEntry, error) {
				locked, err := q.LockDeclaration(ctx, row.AgentID)
				if err != nil {
					return nil, fmt.Errorf("locking a declaration: %w", err)
				}
				if doc, changed, err = c.redactedDeclaration(ctx, row.AgentID, locked.Declaration, rules); err != nil || !changed {
					return nil, err
				}
				if err := q.RewriteDeclaration(ctx, catalogdb.RewriteDeclarationParams{AgentID: row.AgentID, Declaration: doc}); err != nil {
					return nil, fmt.Errorf("rewriting a declaration: %w", err)
				}
				return nil, nil
			}); err != nil {
				return err
			}
		}
		if len(rows) < int(redactionPage) {
			return nil
		}
		after = rows[len(rows)-1].AgentID
	}
}

// redactedDeclaration returns a stored declaration's document as the rules
// leave it, and whether they change it. One that the rules make unreadable
// or too long is left as it is.
func (c *Catalog) redactedDeclaration(ctx context.Context, agent uuid.UUID, stored []byte, rules redactionRules) ([]byte, bool, error) {
	var d Declaration
	if err := json.Unmarshal(stored, &d); err != nil {
		return nil, false, fmt.Errorf("decoding a declaration: %w", err)
	}
	before, err := json.Marshal(d.document())
	if err != nil {
		return nil, false, fmt.Errorf("encoding a declaration: %w", err)
	}
	redacted, err := d.redact(rules.Rules)
	if err != nil {
		c.logger.WarnContext(ctx, "the redaction rules make a declaration unreadable or too long, which the catalog keeps as it is",
			"agent_id", agent.String())
		return nil, false, nil //nolint:nilerr // a document the rules cannot redact stays as it is, as an entry does, and the pass goes on
	}
	after, err := json.Marshal(redacted)
	if err != nil {
		return nil, false, fmt.Errorf("encoding a declaration: %w", err)
	}
	return after, !bytes.Equal(before, after), nil
}
