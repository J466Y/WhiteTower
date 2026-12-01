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
