package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
)

// The bound on what waits for review (CORE-13, DC-10; threat model, T-74).
// What one agent's reports and declarations brought that still waits for
// review is bounded, member by member, by the setting
// catalog.pending_entries_per_agent, so that nobody makes the catalog, or the
// reviewers' queue, grow faster than people decide. A declaration that would
// go beyond it is refused, so that the person who declares is told (the
// reviewer's decision of 2026-12-01); pull request 3 leaves out of a report
// what is beyond it.

// pending counts what waits for review, member by member of the setting.
type pending struct {
	servers, tools, models, definitions, digests int64
}

// pendingMembers are the members of the setting, with their defaults: one
// report's worth (domain model, section 5). Each member is a whole number
// from 1 to ten times its default (the maintainer's rules of 2026-10-22).
var pendingMembers = []struct {
	name      string
	byDefault int64
	of        func(*pending) *int64
}{
	{"servers", MaxReportServers, func(p *pending) *int64 { return &p.servers }},
	{"tools", MaxReportTools, func(p *pending) *int64 { return &p.tools }},
	{"models", MaxReportModels, func(p *pending) *int64 { return &p.models }},
	{"definitions", MaxReportTools, func(p *pending) *int64 { return &p.definitions }},
	{"digests", MaxReportTools, func(p *pending) *int64 { return &p.digests }},
}

// errPendingSetting is the failure of a setting outside its rules: no default
// stands in for it.
var errPendingSetting = errors.New("the setting catalog.pending_entries_per_agent must hold servers, tools, models, definitions and digests, " +
	"each a whole number from 1 to ten times its default, and nothing else")

// pendingBound reads the setting catalog.pending_entries_per_agent, and
// checks it against its rules. Member names are matched exactly, never
// regardless of case.
func pendingBound(ctx context.Context, q *catalogdb.Queries) (pending, error) {
	raw, err := q.SettingValue(ctx, "catalog.pending_entries_per_agent")
	if err != nil {
		return pending{}, fmt.Errorf("reading the setting catalog.pending_entries_per_agent: %w", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || len(members) != len(pendingMembers) {
		return pending{}, errPendingSetting
	}
	var bound pending
	for _, m := range pendingMembers {
		value, ok := members[m.name]
		var n int64
		if !ok || json.Unmarshal(value, &n) != nil || n < 1 || n > 10*m.byDefault {
			return pending{}, errPendingSetting
		}
		*m.of(&bound) = n
	}
	return bound, nil
}

// waitingFrom counts what waits for review that the agent brought.
func waitingFrom(ctx context.Context, q *catalogdb.Queries, agent uuid.UUID) (pending, error) {
	row, err := q.CountPendingFrom(ctx, agent)
	if err != nil {
		return pending{}, fmt.Errorf("counting what waits for review that the agent brought: %w", err)
	}
	return pending{servers: row.Servers, tools: row.Tools, models: row.Models, definitions: row.Definitions, digests: row.Digests}, nil
}

// beyond refuses a change that brings what adding counts, when it would
// leave more than the bound waiting for review of a member it adds to: total
// is what would wait once the change is made.
func beyond(bound, total, adding pending) error {
	for _, m := range pendingMembers {
		if *m.of(&adding) > 0 && *m.of(&total) > *m.of(&bound) {
			return refuse(Conflict, "the agent would have %d %s waiting for review, beyond the bound of %d (catalog.pending_entries_per_agent): "+
				"have the reviewers decide those that wait first", *m.of(&total), m.name, *m.of(&bound))
		}
	}
	return nil
}

// plus returns the sum of two counts.
func (p pending) plus(o pending) pending {
	return pending{
		servers: p.servers + o.servers, tools: p.tools + o.tools, models: p.models + o.models,
		definitions: p.definitions + o.definitions, digests: p.digests + o.digests,
	}
}

// newEntries counts the servers, tools and models of a valid report that the
// catalog lacks, which record would add as discovered entries, reading only.
func newEntries(ctx context.Context, q *catalogdb.Queries, report Report) (pending, error) {
	var refs []string
	seen := map[string]bool{}
	for _, s := range report.Servers {
		if !seen[s.Reference] {
			seen[s.Reference] = true
			refs = append(refs, s.Reference)
		}
	}
	known := map[string]uuid.UUID{}
	if len(refs) > 0 {
		rows, err := q.ServersByReference(ctx, refs)
		if err != nil {
			return pending{}, fmt.Errorf("reading the declared servers: %w", err)
		}
		for _, row := range rows {
			known[row.Reference] = row.ID
		}
	}
	// The tools of a server that the catalog lacks are new; the others are
	// new unless the catalog has their identity.
	toolsOfNew := map[[2]string]bool{}
	tools := map[toolIdentity]bool{}
	params := catalogdb.ReportedToolsParams{AgentID: &report.Agent}
	for _, t := range report.Tools {
		var id toolIdentity
		switch t.Kind {
		case "mcp":
			ref := report.Servers[*t.Server].Reference
			server, ok := known[ref]
			if !ok {
				toolsOfNew[[2]string{ref, t.Name}] = true
				continue
			}
			id = toolIdentity{server: server, name: t.Name}
			params.ServerIds, params.ServerToolNames = append(params.ServerIds, server), append(params.ServerToolNames, t.Name)
		case "builtin":
			id = toolIdentity{provider: t.Provider, typ: t.Type}
			params.Providers, params.Types = append(params.Providers, t.Provider), append(params.Types, t.Type)
		default:
			id = toolIdentity{agent: report.Agent, name: t.Name}
			params.AgentToolNames = append(params.AgentToolNames, t.Name)
		}
		tools[id] = true
	}
	if len(tools) > 0 {
		rows, err := q.ReportedTools(ctx, params)
		if err != nil {
			return pending{}, fmt.Errorf("reading the declared tools: %w", err)
		}
		for _, row := range rows {
			delete(tools, identityOf(row))
		}
	}
	models := map[modelIdentity]bool{}
	var modelParams catalogdb.ReportedModelsParams
	for _, m := range report.Models {
		id := modelIdentity{provider: m.Provider, endpoint: m.Endpoint, name: m.Name}
		if !models[id] {
			models[id] = true
			modelParams.Endpoints, modelParams.Names = append(modelParams.Endpoints, m.Endpoint), append(modelParams.Names, m.Name)
		}
	}
	if len(models) > 0 {
		rows, err := q.ReportedModels(ctx, modelParams)
		if err != nil {
			return pending{}, fmt.Errorf("reading the declared models: %w", err)
		}
		for _, row := range rows {
			delete(models, modelIdentity{provider: row.Provider, endpoint: row.Endpoint, name: row.Name})
		}
	}
	return pending{
		servers: int64(len(refs) - len(known)), tools: int64(len(toolsOfNew) + len(tools)), models: int64(len(models)),
	}, nil
}
