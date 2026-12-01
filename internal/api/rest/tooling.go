package rest

import (
	"context"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/catalog"
)

// The operations of agents' tooling (plan P1-16, step 3). The middleware
// lets an owner through on the own scope of a grant; the catalog checks the
// grant against the agent again, with the inventory's ownership check, as it
// checks separation of duties.

// agentToolingPosition is the position that the cursor of a page of an
// agent's tooling carries.
type agentToolingPosition struct {
	AfterType string    `json:"afterType"`
	AfterKey  string    `json:"afterKey"`
	AfterID   uuid.UUID `json:"afterId"`
}

// ListAgentTooling lists a page of an agent's tooling, by kind and key
// (P1-16, steps 3 and 4).
func (s Server) ListAgentTooling(ctx context.Context, request gen.ListAgentToolingRequestObject) (gen.ListAgentToolingResponseObject, error) {
	if err := s.checkCatalog(); err != nil {
		return nil, err
	}
	params := request.Params
	var pos agentToolingPosition
	size, err := catalogPage(params.Limit, params.Cursor, &pos)
	if err != nil {
		return nil, err
	}
	var after *catalog.ToolingPosition
	if params.Cursor != nil {
		after = &catalog.ToolingPosition{Type: pos.AfterType, Key: pos.AfterKey, ID: pos.AfterID}
	}
	var entryType string
	if params.EntryType != nil {
		entryType = string(*params.EntryType)
	}
	entries, more, err := s.catalog.AgentTooling(ctx, request.Id, entryType, params.Enabled, after, size)
	if err != nil {
		return nil, catalogError(err)
	}
	res := gen.ListAgentTooling200JSONResponse{Entries: make([]gen.AgentToolingEntry, len(entries))}
	for i, e := range entries {
		res.Entries[i] = gen.AgentToolingEntry{
			EntryType: gen.CatalogEntryType(e.Entry.Type), EntryId: e.Entry.ID, Key: e.Entry.Key, Status: gen.CatalogStatus(e.Status),
			// Blocks come with pull request 6.
			Blocked: false, Enabled: e.Enabled, EnabledAt: e.EnabledAt, RequestId: e.Request, LastUsedAt: e.LastUsedAt,
			Declared: e.Declared, Observations: make([]gen.ToolingObservation, len(e.Observations)),
		}
		for j, o := range e.Observations {
			obs := gen.ToolingObservation{
				Source: gen.ToolingObservationSource(o.Source), InstanceId: o.Instance, DefinitionSha256: optionalText(o.Definition),
				Digest: optionalText(o.Digest), FirstSeenAt: o.FirstSeen, LastSeenAt: o.LastSeen, Current: o.Current,
			}
			if o.DeclaredBy != nil {
				obs.DeclaredBy = new(catalogPersonOf(*o.DeclaredBy))
			}
			if o.Origin != "" {
				obs.Origin = new(gen.ToolOrigin(o.Origin))
			}
			res.Entries[i].Observations[j] = obs
		}
	}
	if more {
		last := entries[len(entries)-1].Entry
		next, err := EncodeCursor(agentToolingPosition{AfterType: last.Type, AfterKey: last.Key, AfterID: last.ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// ListAgentToolingRequests lists a page of an agent's requests to enable
// tooling, newest first (P1-16, step 3).
func (s Server) ListAgentToolingRequests(ctx context.Context, request gen.ListAgentToolingRequestsRequestObject) (gen.ListAgentToolingRequestsResponseObject, error) {
	if err := s.checkCatalog(); err != nil {
		return nil, err
	}
	params := request.Params
	var pos idPosition
	size, err := catalogPage(params.Limit, params.Cursor, &pos)
	if err != nil {
		return nil, err
	}
	var before *uuid.UUID
	if params.Cursor != nil {
		before = &pos.Before
	}
	var statuses []string
	if params.Status != nil {
		for _, st := range *params.Status {
			statuses = append(statuses, string(st))
		}
	}
	requests, more, err := s.catalog.ToolingRequests(ctx, request.Id, statuses, before, size)
	if err != nil {
		return nil, catalogError(err)
	}
	res := gen.ListAgentToolingRequests200JSONResponse{Requests: make([]gen.ToolingRequest, len(requests))}
	for i := range requests {
		res.Requests[i] = toolingRequestOf(&requests[i])
	}
	if more {
		next, err := EncodeCursor(idPosition{Before: requests[len(requests)-1].ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// RequestAgentTooling asks that tooling be enabled for an agent (P1-16,
// step 3).
func (s Server) RequestAgentTooling(ctx context.Context, request gen.RequestAgentToolingRequestObject) (gen.RequestAgentToolingResponseObject, error) {
	p, err := s.reviewer(ctx)
	if err != nil {
		return nil, err
	}
	entry := catalog.EntrySelector{Type: string(request.Body.Entry.EntryType), ID: request.Body.Entry.EntryId}
	r, err := s.catalog.RequestTooling(ctx, *p, request.Id, entry, request.Body.Reason)
	if err != nil {
		return nil, catalogError(err)
	}
	return gen.RequestAgentTooling201JSONResponse(toolingRequestOf(r)), nil
}

// ApproveAgentToolingRequest approves a request to enable tooling (P1-16,
// step 3).
func (s Server) ApproveAgentToolingRequest(ctx context.Context, request gen.ApproveAgentToolingRequestRequestObject) (gen.ApproveAgentToolingRequestResponseObject, error) {
	p, err := s.reviewer(ctx)
	if err != nil {
		return nil, err
	}
	var comment string
	if request.Body != nil {
		comment = value(request.Body.Comment)
	}
	r, err := s.catalog.ApproveToolingRequest(ctx, *p, request.Id, request.RequestId, comment)
	if err != nil {
		return nil, catalogError(err)
	}
	return gen.ApproveAgentToolingRequest200JSONResponse(toolingRequestOf(r)), nil
}

// DeclineAgentToolingRequest declines a request to enable tooling (P1-16,
// step 3).
func (s Server) DeclineAgentToolingRequest(ctx context.Context, request gen.DeclineAgentToolingRequestRequestObject) (gen.DeclineAgentToolingRequestResponseObject, error) {
	p, err := s.reviewer(ctx)
	if err != nil {
		return nil, err
	}
	r, err := s.catalog.DeclineToolingRequest(ctx, *p, request.Id, request.RequestId, request.Body.Reason)
	if err != nil {
		return nil, catalogError(err)
	}
	return gen.DeclineAgentToolingRequest200JSONResponse(toolingRequestOf(r)), nil
}

// DisableAgentTooling disables an agent's tooling at once (P1-16, step 3).
func (s Server) DisableAgentTooling(ctx context.Context, request gen.DisableAgentToolingRequestObject) (gen.DisableAgentToolingResponseObject, error) {
	p, err := s.reviewer(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]catalog.EntrySelector, len(request.Body.Entries))
	for i, e := range request.Body.Entries {
		entries[i] = catalog.EntrySelector{Type: string(e.EntryType), ID: e.EntryId}
	}
	disabled, err := s.catalog.DisableTooling(ctx, *p, request.Id, entries, request.Body.Reason)
	if err != nil {
		return nil, catalogError(err)
	}
	res := gen.DisableAgentTooling200JSONResponse{Entries: make([]gen.ToolingEntryRef, len(disabled))}
	for i, e := range disabled {
		res.Entries[i] = toolingEntryOf(e)
	}
	return res, nil
}

// GetAgentDeclaredTooling returns the tooling declared for an agent, with
// its ETag (P1-16, step 3).
func (s Server) GetAgentDeclaredTooling(ctx context.Context, request gen.GetAgentDeclaredToolingRequestObject) (gen.GetAgentDeclaredToolingResponseObject, error) {
	if err := s.checkCatalog(); err != nil {
		return nil, err
	}
	d, err := s.catalog.DeclaredTooling(ctx, request.Id)
	if err != nil {
		return nil, catalogError(err)
	}
	return gen.GetAgentDeclaredTooling200JSONResponse{Body: declaredToolingOf(d), Headers: gen.GetAgentDeclaredTooling200ResponseHeaders{ETag: ETag(d.Version)}}, nil
}

// DeclareAgentTooling replaces the tooling declared for an agent (P1-16,
// step 3).
func (s Server) DeclareAgentTooling(ctx context.Context, request gen.DeclareAgentToolingRequestObject) (gen.DeclareAgentToolingResponseObject, error) {
	p, version, err := s.reviewOf(ctx, request.Params.IfMatch)
	if err != nil {
		return nil, err
	}
	body := request.Body
	d := catalog.Declaration{
		Servers: make([]catalog.DeclaredServer, len(body.Servers)), Tools: make([]catalog.DeclaredTool, len(body.Tools)),
		Models: make([]catalog.DeclaredModel, len(body.Models)),
	}
	for i, s := range body.Servers {
		d.Servers[i] = catalog.DeclaredServer{
			Reference: s.Reference, Transport: string(s.Transport), Name: value(s.Name), Version: value(s.Version), Display: value(s.DisplayForm),
		}
	}
	for i, t := range body.Tools {
		d.Tools[i] = catalog.DeclaredTool{Kind: string(t.Kind), Name: t.Name, Server: t.Server, Provider: value(t.Provider), Type: value(t.Type)}
	}
	for i, m := range body.Models {
		d.Models[i] = catalog.DeclaredModel{Provider: m.Provider, Endpoint: m.Endpoint, Name: m.Name}
	}
	declared, err := s.catalog.DeclareTooling(ctx, *p, request.Id, version, d)
	if err != nil {
		return nil, catalogError(err)
	}
	return gen.DeclareAgentTooling200JSONResponse{Body: declaredToolingOf(declared), Headers: gen.DeclareAgentTooling200ResponseHeaders{ETag: ETag(declared.Version)}}, nil
}

// declaredToolingOf is how the API shows the tooling declared for an agent.
func declaredToolingOf(d *catalog.Declaration) gen.DeclaredTooling {
	res := gen.DeclaredTooling{
		Servers: make([]gen.DeclaredServer, len(d.Servers)), Tools: make([]gen.DeclaredTool, len(d.Tools)),
		Models: make([]gen.DeclaredModel, len(d.Models)), DeclaredAt: d.DeclaredAt,
	}
	for i, s := range d.Servers {
		res.Servers[i] = gen.DeclaredServer{
			Reference: s.Reference, Transport: gen.DeclaredServerTransport(s.Transport), Name: optionalText(s.Name),
			Version: optionalText(s.Version), DisplayForm: optionalText(s.Display),
		}
	}
	for i, t := range d.Tools {
		res.Tools[i] = gen.DeclaredTool{Kind: gen.ToolKind(t.Kind), Name: t.Name, Server: t.Server, Provider: optionalText(t.Provider), Type: optionalText(t.Type)}
	}
	for i, m := range d.Models {
		res.Models[i] = gen.DeclaredModel{Provider: m.Provider, Endpoint: m.Endpoint, Name: m.Name}
	}
	if d.DeclaredBy != nil {
		res.DeclaredBy = new(catalogPersonOf(*d.DeclaredBy))
	}
	return res
}

// toolingRequestOf is how the API shows a request to enable tooling.
func toolingRequestOf(r *catalog.ToolingRequest) gen.ToolingRequest {
	res := gen.ToolingRequest{
		Id: r.ID, AgentId: r.Agent, Entry: toolingEntryOf(r.Entry), Reason: r.Reason,
		RequestedBy: catalogPersonOf(r.RequestedBy), RequestedAt: r.RequestedAt, Status: gen.CatalogRequestStatus(r.Status),
		DecidedAt: r.DecidedAt, Comment: optionalText(r.Comment),
	}
	if r.DecidedBy != nil {
		res.DecidedBy = new(catalogPersonOf(*r.DecidedBy))
	}
	if r.Status == "approved" {
		enabled := make([]gen.ToolingEntryRef, len(r.Enabled))
		for i, e := range r.Enabled {
			enabled[i] = toolingEntryOf(e)
		}
		res.Enabled = &enabled
	}
	return res
}

// toolingEntryOf is how the API names an entry of an agent's tooling.
func toolingEntryOf(e catalog.EntryRef) gen.ToolingEntryRef {
	return gen.ToolingEntryRef{EntryType: gen.CatalogEntryType(e.Type), EntryId: e.ID, Key: e.Key}
}
