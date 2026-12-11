package rest

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// The operations of the inventory and the inbox (plan P1-04). Their contract
// was agreed before they are built (step 1), so that the console and the CLI
// can work against it: each one not built yet answers not_implemented until
// the pull request of its step builds it (the plan's progress notes).

// notBuilt is the answer of an operation that is agreed but not built yet.
func notBuilt() error {
	return problem.New(problem.NotImplemented, "this operation is agreed but not built yet")
}

// The positions that the cursors of the inventory's lists carry.
type (
	slugPosition struct {
		After string `json:"after"`
	}
	idPosition struct {
		Before uuid.UUID `json:"before"`
	}
	assignmentPosition struct {
		After uuid.UUID `json:"after"`
		Ended bool      `json:"ended"`
	}
	reviewPosition struct {
		DueAt time.Time `json:"dueAt"`
		ID    uuid.UUID `json:"id"`
	}
	instancePosition struct {
		ConnectedAt time.Time `json:"connectedAt"`
		ID          uuid.UUID `json:"id"`
	}
	inboxPosition struct {
		CreatedAt time.Time `json:"createdAt"`
		ID        uuid.UUID `json:"id"`
	}
)

// inventoryCaller returns the principal that the middleware authenticated,
// for an operation of the inventory.
func (s Server) inventoryCaller(ctx context.Context) (*auth.Principal, error) {
	if s.inventory == nil {
		return nil, problem.New(problem.Internal, "")
	}
	p := auth.PrincipalFrom(ctx)
	if p == nil {
		return nil, problem.New(problem.Unauthenticated, "this operation needs a session or an API token")
	}
	return p, nil
}

// inventoryError answers a refusal of the inventory with its problem; any
// other error is internal, and its cause goes to the log only.
func inventoryError(err error) error {
	var r *inventory.Refusal
	if !errors.As(err, &r) {
		return err
	}
	switch r.Kind {
	case inventory.Invalid:
		return problem.New(problem.BadRequest, r.Detail)
	case inventory.NotFound:
		return problem.New(problem.NotFound, r.Detail)
	case inventory.Forbidden:
		return problem.New(problem.Forbidden, r.Detail)
	case inventory.Conflict:
		return problem.New(problem.Conflict, r.Detail)
	case inventory.Stale:
		return Stale()
	case inventory.Busy:
		p := problem.New(problem.RateLimited, r.Detail)
		p.RetryAfter = time.Second
		return p
	case inventory.TimedOut:
		p := problem.New(problem.Unavailable, r.Detail)
		p.RetryAfter = 5 * time.Second
		return p
	default:
		return err
	}
}

// ListAgents lists a page of the agents that match the filters, by slug
// (P1-04, steps 2 and 9).
func (s Server) ListAgents(ctx context.Context, request gen.ListAgentsRequestObject) (gen.ListAgentsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	params := request.Params
	size, err := PageSize(params.Limit)
	if err != nil {
		return nil, err
	}
	var pos slugPosition
	if params.Cursor != nil {
		if err := DecodeCursor(*params.Cursor, &pos); err != nil {
			return nil, err
		}
	}
	filter := agentFilterOf(params.State, params.OwnerId, params.RiskTier, params.Environment, params.Coverage,
		params.Label, params.UseCaseId, params.Q)
	agents, after, err := s.inventory.List(ctx, *p, filter, pos.After, size)
	if err != nil {
		return nil, s.listError(ctx, "listAgents", err)
	}
	res := gen.ListAgents200JSONResponse{Agents: make([]gen.Agent, len(agents))}
	for i := range agents {
		res.Agents[i] = agentOf(&agents[i])
	}
	if after != "" {
		next, err := EncodeCursor(slugPosition{After: after})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// agentFilterOf reads the filters that listAgents and exportAgents share
// (INV-09), as the inventory takes them: the inventory checks them.
func agentFilterOf(states *gen.AgentStateFilter, owner *gen.AgentOwnerFilter, tiers *gen.AgentRiskTierFilter,
	environment *gen.AgentEnvironmentFilter, coverage *gen.AgentCoverageFilter, labels *gen.AgentLabelFilter,
	useCase *gen.AgentUseCaseFilter, q *gen.AgentSearch,
) inventory.AgentFilter {
	f := inventory.AgentFilter{OwnerID: owner, UseCaseID: useCase, Environment: value(environment), Text: value(q)}
	if states != nil {
		for _, st := range *states {
			f.States = append(f.States, string(st))
		}
	}
	if tiers != nil {
		for _, t := range *tiers {
			f.RiskTiers = append(f.RiskTiers, string(t))
		}
	}
	if coverage != nil {
		for _, c := range *coverage {
			f.Coverage = append(f.Coverage, string(c))
		}
	}
	if labels != nil {
		f.Labels = *labels
	}
	return f
}

// listError answers a refusal of a list of the inventory with its problem. A
// list that took longer than the inventory lets it run is logged, with the
// operation and, through the context, the caller's ID, but never what the
// caller looked for.
func (s Server) listError(ctx context.Context, operation string, err error) error {
	var r *inventory.Refusal
	if errors.As(err, &r) && r.Kind == inventory.TimedOut {
		s.logger.WarnContext(ctx, "a list of the inventory ran out of time", "operation", operation)
	}
	return inventoryError(err)
}

// ProposeAgent registers an agent as a draft, transition T1 (P1-04, step 2).
func (s Server) ProposeAgent(ctx context.Context, request gen.ProposeAgentRequestObject) (gen.ProposeAgentResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	b := request.Body
	in := inventory.NewAgent{
		Slug:               b.Slug,
		Name:               b.Name,
		Description:        b.Description,
		Kind:               string(b.Kind),
		Vendor:             value(b.Vendor),
		Framework:          value(b.Framework),
		DeploymentLocation: b.DeploymentLocation,
		Environments:       b.Environments,
		RiskTier:           string(b.RiskTier),
		DataCategories:     b.DataCategories,
		UseCaseID:          b.UseCaseId,
	}
	if b.AiActClassification != nil {
		in.AIActClassification = string(*b.AiActClassification)
	}
	if b.Labels != nil {
		in.Labels = *b.Labels
	}
	if b.Harness != nil {
		in.Harness = &inventory.Harness{Description: b.Harness.Description}
	}
	if b.HaltMode != nil {
		in.HaltMode = string(*b.HaltMode)
	}
	if b.DrillEligible != nil {
		in.DrillEligible = *b.DrillEligible
	}
	a, err := s.inventory.Propose(ctx, *p, in)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.ProposeAgent201JSONResponse{Body: agentOf(a), Headers: gen.ProposeAgent201ResponseHeaders{ETag: ETag(a.Version)}}, nil
}

// ImportAgents proposes and edits agents from a YAML file, or says what it
// would do with them (P1-04, step 11). yamlRequest has checked the body's type
// and bounded how long the client takes to send it; the inventory reads it.
func (s Server) ImportAgents(ctx context.Context, request gen.ImportAgentsRequestObject) (gen.ImportAgentsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	dryRun := request.Params.DryRun != nil && *request.Params.DryRun
	res, err := s.inventory.Import(ctx, *p, request.Body, dryRun, recheckOf(ctx))
	switch {
	case errors.As(err, new(*http.MaxBytesError)):
		return nil, problem.New(problem.PayloadTooLarge, "the request body is larger than the server accepts")
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, problem.New(problem.BadRequest, "the file did not arrive within 30 seconds")
	case err != nil:
		return nil, inventoryError(err)
	}
	out := gen.ImportAgents200JSONResponse{DryRun: res.DryRun, Agents: make([]gen.AgentImportOutcome, len(res.Agents))}
	for i, a := range res.Agents {
		o := gen.AgentImportOutcome{Slug: a.Slug, Outcome: gen.AgentImportOutcomeOutcome(a.Outcome), Problem: importProblemOf(a.Refusal)}
		if a.ID != uuid.Nil {
			o.Id = &a.ID
		}
		if len(a.Changed) > 0 {
			o.Changed = &a.Changed
		}
		if t := a.Transfer; t != nil {
			o.Transfer = &gen.AgentImportTransfer{Outcome: gen.AgentImportTransferOutcome(t.Outcome), Problem: importProblemOf(t.Refusal)}
			if t.ID != uuid.Nil {
				o.Transfer.Id = &t.ID
			}
		}
		out.Agents[i] = o
	}
	return out, nil
}

// importProblemOf is the problem that the API's own operation answers to a
// refusal of the inventory, as an import's answer gives it for one agent.
func importProblemOf(r *inventory.Refusal) *gen.AgentImportProblem {
	if r == nil {
		return nil
	}
	var p *problem.Problem
	if !errors.As(inventoryError(r), &p) {
		return nil
	}
	return &gen.AgentImportProblem{Code: string(p.Code), Detail: p.Detail}
}

// GetAgent returns an agent, with its ETag (P1-04, step 2).
func (s Server) GetAgent(ctx context.Context, request gen.GetAgentRequestObject) (gen.GetAgentResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.inventory.Get(ctx, *p, request.Id)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.GetAgent200JSONResponse{Body: agentOf(a), Headers: gen.GetAgent200ResponseHeaders{ETag: ETag(a.Version)}}, nil
}

// EditAgent changes an agent's metadata, at the version that If-Match names
// (P1-04, step 2).
func (s Server) EditAgent(ctx context.Context, request gen.EditAgentRequestObject) (gen.EditAgentResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	version, err := IfMatch(value(request.Params.IfMatch))
	if err != nil {
		return nil, err
	}
	b := request.Body
	ch := inventory.AgentChanges{
		Name:                b.Name,
		Description:         b.Description,
		Vendor:              b.Vendor,
		Framework:           b.Framework,
		DeploymentLocation:  b.DeploymentLocation,
		Environments:        b.Environments,
		RiskTier:            (*string)(b.RiskTier),
		AIActClassification: (*string)(b.AiActClassification),
		DataCategories:      b.DataCategories,
		UseCaseID:           b.UseCaseId,
		HaltMode:            (*string)(b.HaltMode),
		DrillEligible:       b.DrillEligible,
	}
	if b.Labels != nil {
		labels := map[string]string(*b.Labels)
		ch.Labels = &labels
	}
	if b.Harness != nil {
		ch.Harness = &inventory.Harness{Description: b.Harness.Description}
	}
	a, err := s.inventory.Edit(ctx, *p, request.Id, version, ch)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.EditAgent200JSONResponse{Body: agentOf(a), Headers: gen.EditAgent200ResponseHeaders{ETag: ETag(a.Version)}}, nil
}

// GetAgentActions says which lifecycle actions the caller may take on an
// agent, and what refuses the others (P1-04, step 5).
func (s Server) GetAgentActions(ctx context.Context, request gen.GetAgentActionsRequestObject) (gen.GetAgentActionsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	state, actions, err := s.inventory.Actions(ctx, *p, request.Id)
	if err != nil {
		return nil, inventoryError(err)
	}
	res := gen.GetAgentActions200JSONResponse{LifecycleState: gen.LifecycleState(state), Actions: make([]gen.AgentAction, len(actions))}
	for i, a := range actions {
		res.Actions[i] = gen.AgentAction{
			Action:          gen.RequestedAction(a.Action),
			Transition:      a.Transition,
			Available:       len(a.RefusedBy) == 0,
			CommentRequired: a.CommentRequired,
			RefusedBy:       a.RefusedBy,
		}
	}
	return res, nil
}

// ListAgentTransitions lists an agent's lifecycle history, newest first
// (P1-04, step 5).
func (s Server) ListAgentTransitions(ctx context.Context, request gen.ListAgentTransitionsRequestObject) (gen.ListAgentTransitionsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	before, err := beforeOf(request.Params.Cursor)
	if err != nil {
		return nil, err
	}
	records, more, err := s.inventory.Transitions(ctx, *p, request.Id, before, size)
	if err != nil {
		return nil, inventoryError(err)
	}
	res := gen.ListAgentTransitions200JSONResponse{Transitions: make([]gen.Transition, len(records))}
	for i, r := range records {
		t := gen.Transition{
			Id:           r.ID,
			Transition:   r.Transition,
			Action:       gen.LifecycleAction(r.Action),
			ToState:      gen.LifecycleState(r.To),
			Actor:        gen.Actor{Type: gen.ActorType(r.Actor.Type), Id: r.Actor.ID, DisplayName: optionalText(r.Actor.DisplayName)},
			Comment:      optionalText(r.Comment),
			StateVersion: r.StateVersion,
			OccurredAt:   r.OccurredAt,
		}
		if r.From != "" {
			from := gen.LifecycleState(r.From)
			t.FromState = &from
		}
		if r.Reason != "" {
			reason := gen.SuspensionReason(r.Reason)
			t.Reason = &reason
		}
		res.Transitions[i] = t
	}
	if more {
		next, err := EncodeCursor(idPosition{Before: records[len(records)-1].ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// TransitionAgent takes a lifecycle action on an agent, at the version that
// If-Match names (P1-04, step 5).
func (s Server) TransitionAgent(ctx context.Context, request gen.TransitionAgentRequestObject) (gen.TransitionAgentResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	version, err := IfMatch(value(request.Params.IfMatch))
	if err != nil {
		return nil, err
	}
	a, err := s.inventory.Transition(ctx, *p, request.Id, version, string(request.Body.Action), value(request.Body.Comment))
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.TransitionAgent200JSONResponse{Body: agentOf(a), Headers: gen.TransitionAgent200ResponseHeaders{ETag: ETag(a.Version)}}, nil
}

// ListAgentInstances lists the module instances that serve an agent, the
// latest connection first (P1-04, step 8).
func (s Server) ListAgentInstances(ctx context.Context, request gen.ListAgentInstancesRequestObject) (gen.ListAgentInstancesResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	var before *inventory.InstancePosition
	if request.Params.Cursor != nil {
		var pos instancePosition
		if err := DecodeCursor(*request.Params.Cursor, &pos); err != nil {
			return nil, err
		}
		before = &inventory.InstancePosition{ConnectedAt: pos.ConnectedAt, ID: pos.ID}
	}
	instances, more, err := s.inventory.Instances(ctx, *p, request.Id, before, size)
	if err != nil {
		return nil, inventoryError(err)
	}
	res := gen.ListAgentInstances200JSONResponse{Instances: make([]gen.Instance, len(instances))}
	for i, in := range instances {
		res.Instances[i] = gen.Instance{
			Id:                   in.ID,
			ModuleId:             in.ModuleID,
			ModuleSlug:           in.ModuleSlug,
			InstanceKey:          in.InstanceKey,
			ModuleVersion:        in.ModuleVersion,
			ContractVersion:      in.ContractVersion,
			Host:                 optionalText(in.Host),
			Status:               gen.InstanceStatus(in.Status),
			ConnectedAt:          in.ConnectedAt,
			LastSeenAt:           in.LastSeenAt,
			DisconnectedAt:       in.DisconnectedAt,
			ActiveBundleVersion:  in.ActiveBundleVersion,
			ObservedStateVersion: in.ObservedStateVersion,
		}
	}
	if more {
		last := instances[len(instances)-1]
		next, err := EncodeCursor(instancePosition{ConnectedAt: last.ConnectedAt, ID: last.ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// ListAgentOwners lists an agent's owner assignments, current ones first,
// each the latest assigned first (P1-04, step 3).
func (s Server) ListAgentOwners(ctx context.Context, request gen.ListAgentOwnersRequestObject) (gen.ListAgentOwnersResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	var pos assignmentPosition
	if request.Params.Cursor != nil {
		if err := DecodeCursor(*request.Params.Cursor, &pos); err != nil {
			return nil, err
		}
	}
	var after *uuid.UUID
	if pos.After != uuid.Nil {
		after = &pos.After
	}
	owners, more, err := s.inventory.Owners(ctx, *p, request.Id, after, pos.Ended, size)
	if err != nil {
		return nil, inventoryError(err)
	}
	res := gen.ListAgentOwners200JSONResponse{Owners: make([]gen.OwnerAssignment, len(owners))}
	for i := range owners {
		res.Owners[i] = assignmentOf(&owners[i])
	}
	if more {
		last := owners[len(owners)-1]
		next, err := EncodeCursor(assignmentPosition{After: last.ID, Ended: last.EndedAt != nil})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// ReassignAgentOwner makes another principal an agent's primary owner at
// once, at the version that If-Match names (P1-04, step 3).
func (s Server) ReassignAgentOwner(ctx context.Context, request gen.ReassignAgentOwnerRequestObject) (gen.ReassignAgentOwnerResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	version, err := IfMatch(value(request.Params.IfMatch))
	if err != nil {
		return nil, err
	}
	a, err := s.inventory.Reassign(ctx, *p, request.Id, version, request.Body.PrincipalId, request.Body.Reason)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.ReassignAgentOwner200JSONResponse{Body: agentOf(a), Headers: gen.ReassignAgentOwner200ResponseHeaders{ETag: ETag(a.Version)}}, nil
}

// AddAgentDelegate makes a principal a delegate of an agent (P1-04, step 3).
func (s Server) AddAgentDelegate(ctx context.Context, request gen.AddAgentDelegateRequestObject) (gen.AddAgentDelegateResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	assignment, err := s.inventory.AddDelegate(ctx, *p, request.Id, request.Body.PrincipalId)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.AddAgentDelegate201JSONResponse(assignmentOf(assignment)), nil
}

// RemoveAgentDelegate ends a delegate's assignment, for a reason (P1-04,
// step 3).
func (s Server) RemoveAgentDelegate(ctx context.Context, request gen.RemoveAgentDelegateRequestObject) (gen.RemoveAgentDelegateResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.inventory.RemoveDelegate(ctx, *p, request.Id, request.PrincipalId, value(request.Params.Reason)); err != nil {
		return nil, inventoryError(err)
	}
	return gen.RemoveAgentDelegate204Response{}, nil
}

// RequestOwnershipTransfer offers an agent's ownership to another principal
// (P1-04, step 3).
func (s Server) RequestOwnershipTransfer(ctx context.Context, request gen.RequestOwnershipTransferRequestObject) (gen.RequestOwnershipTransferResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.inventory.RequestTransfer(ctx, *p, request.Id, request.Body.PrincipalId)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.RequestOwnershipTransfer201JSONResponse(transferOf(t)), nil
}

// CancelOwnershipTransfer cancels a pending ownership transfer (P1-04, step 3).
func (s Server) CancelOwnershipTransfer(ctx context.Context, request gen.CancelOwnershipTransferRequestObject) (gen.CancelOwnershipTransferResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.inventory.CancelTransfer(ctx, *p, request.Id, request.TransferId); err != nil {
		return nil, inventoryError(err)
	}
	return gen.CancelOwnershipTransfer204Response{}, nil
}

// AcceptOwnershipTransfer makes the principal a transfer names the agent's
// primary owner (P1-04, step 3).
func (s Server) AcceptOwnershipTransfer(ctx context.Context, request gen.AcceptOwnershipTransferRequestObject) (gen.AcceptOwnershipTransferResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.inventory.AcceptTransfer(ctx, *p, request.Id, request.TransferId)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.AcceptOwnershipTransfer200JSONResponse(transferOf(t)), nil
}

// DeclineOwnershipTransfer declines a pending ownership transfer (P1-04,
// step 3).
func (s Server) DeclineOwnershipTransfer(ctx context.Context, request gen.DeclineOwnershipTransferRequestObject) (gen.DeclineOwnershipTransferResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.inventory.DeclineTransfer(ctx, *p, request.Id, request.TransferId)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.DeclineOwnershipTransfer200JSONResponse(transferOf(t)), nil
}

// ListUseCases lists a page of the use cases that match the filters, newest
// first (P1-04, steps 4 and 9).
func (s Server) ListUseCases(ctx context.Context, request gen.ListUseCasesRequestObject) (gen.ListUseCasesResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	params := request.Params
	size, err := PageSize(params.Limit)
	if err != nil {
		return nil, err
	}
	before, err := beforeOf(params.Cursor)
	if err != nil {
		return nil, err
	}
	filter := inventory.UseCaseFilter{Text: value(params.Q)}
	if params.Status != nil {
		for _, st := range *params.Status {
			filter.Statuses = append(filter.Statuses, string(st))
		}
	}
	useCases, more, err := s.inventory.ListUseCases(ctx, *p, filter, before, size)
	if err != nil {
		return nil, s.listError(ctx, "listUseCases", err)
	}
	res := gen.ListUseCases200JSONResponse{UseCases: make([]gen.UseCase, len(useCases))}
	for i := range useCases {
		res.UseCases[i] = useCaseOf(&useCases[i])
	}
	if more {
		next, err := EncodeCursor(idPosition{Before: useCases[len(useCases)-1].ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// CreateUseCase creates a use case as a draft (P1-04, step 4).
func (s Server) CreateUseCase(ctx context.Context, request gen.CreateUseCaseRequestObject) (gen.CreateUseCaseResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	b := request.Body
	in := inventory.NewUseCase{
		Title:                 b.Title,
		Description:           b.Description,
		BusinessJustification: b.BusinessJustification,
		DataCategories:        b.DataCategories,
		AffectedPersons:       value(b.AffectedPersons),
		Conditions:            value(b.Conditions),
	}
	if b.AiActClassification != nil {
		in.AIActClassification = string(*b.AiActClassification)
	}
	uc, err := s.inventory.CreateUseCase(ctx, *p, in)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.CreateUseCase201JSONResponse{Body: useCaseOf(uc), Headers: gen.CreateUseCase201ResponseHeaders{ETag: ETag(uc.Version)}}, nil
}

// GetUseCase returns a use case, with its ETag (P1-04, step 4).
func (s Server) GetUseCase(ctx context.Context, request gen.GetUseCaseRequestObject) (gen.GetUseCaseResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	uc, err := s.inventory.GetUseCase(ctx, *p, request.Id)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.GetUseCase200JSONResponse{Body: useCaseOf(uc), Headers: gen.GetUseCase200ResponseHeaders{ETag: ETag(uc.Version)}}, nil
}

// EditUseCase changes a use case that no decision has made final, at the
// version that If-Match names (P1-04, step 4).
func (s Server) EditUseCase(ctx context.Context, request gen.EditUseCaseRequestObject) (gen.EditUseCaseResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	version, err := IfMatch(value(request.Params.IfMatch))
	if err != nil {
		return nil, err
	}
	b := request.Body
	uc, err := s.inventory.EditUseCase(ctx, *p, request.Id, version, inventory.UseCaseChanges{
		Title:                 b.Title,
		Description:           b.Description,
		BusinessJustification: b.BusinessJustification,
		DataCategories:        b.DataCategories,
		AffectedPersons:       b.AffectedPersons,
		AIActClassification:   (*string)(b.AiActClassification),
		Conditions:            b.Conditions,
	})
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.EditUseCase200JSONResponse{Body: useCaseOf(uc), Headers: gen.EditUseCase200ResponseHeaders{ETag: ETag(uc.Version)}}, nil
}

// ListUseCaseDecisions lists the advisory committee's decisions on a use case
// (P1-04, step 4).
func (s Server) ListUseCaseDecisions(ctx context.Context, request gen.ListUseCaseDecisionsRequestObject) (gen.ListUseCaseDecisionsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	before, err := beforeOf(request.Params.Cursor)
	if err != nil {
		return nil, err
	}
	decisions, more, err := s.inventory.Decisions(ctx, *p, request.Id, before, size)
	if err != nil {
		return nil, inventoryError(err)
	}
	res := gen.ListUseCaseDecisions200JSONResponse{Decisions: make([]gen.UseCaseDecision, len(decisions))}
	for i, d := range decisions {
		res.Decisions[i] = gen.UseCaseDecision{
			Id:        d.ID,
			Decision:  gen.UseCaseDecisionDecision(d.Decision),
			Comment:   d.Comment,
			AgentId:   d.AgentID,
			DecidedBy: personOf(d.DecidedBy),
			DecidedAt: d.DecidedAt,
		}
	}
	if more {
		next, err := EncodeCursor(idPosition{Before: decisions[len(decisions)-1].ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// ListDataCategories lists the data categories that agents and use cases may
// name (P1-04, step 2).
func (s Server) ListDataCategories(ctx context.Context, _ gen.ListDataCategoriesRequestObject) (gen.ListDataCategoriesResponseObject, error) {
	if _, err := s.inventoryCaller(ctx); err != nil {
		return nil, err
	}
	categories, err := s.inventory.DataCategories(ctx)
	if err != nil {
		return nil, err
	}
	return gen.ListDataCategories200JSONResponse{DataCategories: categories}, nil
}

// ListAgentReviews lists an agent's periodic reviews, the latest due first
// (P1-04, step 6).
func (s Server) ListAgentReviews(ctx context.Context, request gen.ListAgentReviewsRequestObject) (gen.ListAgentReviewsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	before, err := reviewPositionOf(request.Params.Cursor)
	if err != nil {
		return nil, err
	}
	reviews, more, err := s.inventory.AgentReviews(ctx, *p, request.Id, before, size)
	if err != nil {
		return nil, inventoryError(err)
	}
	list, err := reviewListOf(reviews, more)
	if err != nil {
		return nil, err
	}
	return gen.ListAgentReviews200JSONResponse(list), nil
}

// ListReviews lists the periodic reviews that match the filters, the
// earliest due first (P1-04, step 6).
func (s Server) ListReviews(ctx context.Context, request gen.ListReviewsRequestObject) (gen.ListReviewsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	after, err := reviewPositionOf(request.Params.Cursor)
	if err != nil {
		return nil, err
	}
	filter := inventory.ReviewFilter{Overdue: request.Params.Overdue}
	if request.Params.Status != nil {
		for _, st := range *request.Params.Status {
			filter.Statuses = append(filter.Statuses, string(st))
		}
	}
	reviews, more, err := s.inventory.ListReviews(ctx, *p, filter, after, size)
	if err != nil {
		return nil, inventoryError(err)
	}
	list, err := reviewListOf(reviews, more)
	if err != nil {
		return nil, err
	}
	return gen.ListReviews200JSONResponse(list), nil
}

// GetReview returns a periodic review, with its ETag and, while it is open,
// its candidates to disable (P1-04, step 6).
func (s Server) GetReview(ctx context.Context, request gen.GetReviewRequestObject) (gen.GetReviewResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	r, err := s.inventory.GetReview(ctx, *p, request.Id)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.GetReview200JSONResponse{Body: reviewOf(r), Headers: gen.GetReview200ResponseHeaders{ETag: ETag(r.Version)}}, nil
}

// CompleteReview records the owner's attestation of a review, at the version
// that If-Match names (P1-04, step 6).
func (s Server) CompleteReview(ctx context.Context, request gen.CompleteReviewRequestObject) (gen.CompleteReviewResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	version, err := IfMatch(value(request.Params.IfMatch))
	if err != nil {
		return nil, err
	}
	b := request.Body
	att := inventory.Attestation{
		StillNeeded:           b.StillNeeded,
		OwnerStillRight:       b.OwnerStillRight,
		DataCategoriesCurrent: b.DataCategoriesCurrent,
		PolicyAdequate:        b.PolicyAdequate,
		ToolingStillNeeded:    b.ToolingStillNeeded,
		Comment:               value(b.Comment),
	}
	if b.KeptTooling != nil {
		att.KeptTooling = *b.KeptTooling
	}
	r, err := s.inventory.CompleteReview(ctx, *p, request.Id, version, att)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.CompleteReview200JSONResponse{Body: reviewOf(r), Headers: gen.CompleteReview200ResponseHeaders{ETag: ETag(r.Version)}}, nil
}

// SignOffReview records the advisory committee's sign-off of a review, at the
// version that If-Match names (P1-04, step 6).
func (s Server) SignOffReview(ctx context.Context, request gen.SignOffReviewRequestObject) (gen.SignOffReviewResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	version, err := IfMatch(value(request.Params.IfMatch))
	if err != nil {
		return nil, err
	}
	r, err := s.inventory.SignOffReview(ctx, *p, request.Id, version)
	if err != nil {
		return nil, inventoryError(err)
	}
	return gen.SignOffReview200JSONResponse{Body: reviewOf(r), Headers: gen.SignOffReview200ResponseHeaders{ETag: ETag(r.Version)}}, nil
}

// ListInboxItems lists the work and the notices that wait for the caller,
// newest first (P1-04, step 10; UI-09).
func (s Server) ListInboxItems(ctx context.Context, request gen.ListInboxItemsRequestObject) (gen.ListInboxItemsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	var after *inventory.InboxPosition
	if request.Params.Cursor != nil {
		var pos inboxPosition
		if err := DecodeCursor(*request.Params.Cursor, &pos); err != nil {
			return nil, err
		}
		after = &inventory.InboxPosition{CreatedAt: pos.CreatedAt, ID: pos.ID}
	}
	items, more, err := s.inventory.Inbox(ctx, *p, after, size)
	if err != nil {
		return nil, s.listError(ctx, "listInboxItems", err)
	}
	res := gen.ListInboxItems200JSONResponse{Items: make([]gen.InboxItem, len(items))}
	for i := range items {
		res.Items[i] = inboxItemOf(&items[i])
	}
	if more {
		last := items[len(items)-1]
		next, err := EncodeCursor(inboxPosition{CreatedAt: last.CreatedAt, ID: last.ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// DismissInboxItem takes a notice out of the caller's own inbox (P1-04,
// step 10).
func (s Server) DismissInboxItem(ctx context.Context, request gen.DismissInboxItemRequestObject) (gen.DismissInboxItemResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.inventory.Dismiss(ctx, *p, request.Id); err != nil {
		return nil, inventoryError(err)
	}
	return gen.DismissInboxItem204Response{}, nil
}

// inboxItemOf is how the API shows an item of the inbox: its subject and
// its agent by ID only.
func inboxItemOf(i *inventory.InboxItem) gen.InboxItem {
	out := gen.InboxItem{
		Id: i.ID, Kind: i.Kind, SubjectType: i.SubjectType, SubjectId: i.SubjectID, AgentId: i.AgentID,
		CreatedAt: i.CreatedAt, Dismissible: &i.Dismissible,
	}
	if i.Role != "" {
		role := gen.InboxItemRole(i.Role)
		out.Role = &role
	}
	return out
}

// beforeOf reads the position of a cursor of a list that goes newest first.
func beforeOf(cursor *gen.Cursor) (*uuid.UUID, error) {
	if cursor == nil {
		return nil, nil
	}
	var pos idPosition
	if err := DecodeCursor(*cursor, &pos); err != nil {
		return nil, err
	}
	return &pos.Before, nil
}

// reviewPositionOf reads the position of a cursor of a list of reviews.
func reviewPositionOf(cursor *gen.Cursor) (*inventory.ReviewPosition, error) {
	if cursor == nil {
		return nil, nil
	}
	var pos reviewPosition
	if err := DecodeCursor(*cursor, &pos); err != nil {
		return nil, err
	}
	return &inventory.ReviewPosition{DueAt: pos.DueAt, ID: pos.ID}, nil
}

// reviewListOf is how the API shows a page of reviews: without the
// candidates to disable, which only a review read on its own shows.
func reviewListOf(reviews []inventory.Review, more bool) (gen.ReviewList, error) {
	list := gen.ReviewList{Reviews: make([]gen.Review, len(reviews))}
	for i := range reviews {
		list.Reviews[i] = reviewOf(&reviews[i])
	}
	if more {
		last := reviews[len(reviews)-1]
		next, err := EncodeCursor(reviewPosition{DueAt: last.DueAt, ID: last.ID})
		if err != nil {
			return list, err
		}
		list.NextCursor = &next
	}
	return list, nil
}

// reviewOf is how the API shows a review.
func reviewOf(r *inventory.Review) gen.Review {
	out := gen.Review{
		Id:              r.ID,
		AgentId:         r.AgentID,
		Status:          gen.ReviewStatus(r.Status),
		DueAt:           r.DueAt,
		GraceEndsAt:     r.GraceEndsAt,
		Overdue:         r.Overdue,
		SignoffRequired: r.SignoffRequired,
		CompletedAt:     r.CompletedAt,
		SignedOffAt:     r.SignedOffAt,
		CreatedAt:       r.CreatedAt,
	}
	if r.CompletedBy != nil {
		p := personOf(*r.CompletedBy)
		out.CompletedBy = &p
	}
	if r.SignedOffBy != nil {
		p := personOf(*r.SignedOffBy)
		out.SignedOffBy = &p
	}
	if a := r.Attestation; a != nil {
		out.Attestation = &gen.ReviewAttestation{
			StillNeeded:           a.StillNeeded,
			OwnerStillRight:       a.OwnerStillRight,
			DataCategoriesCurrent: a.DataCategoriesCurrent,
			PolicyAdequate:        a.PolicyAdequate,
			ToolingStillNeeded:    a.ToolingStillNeeded,
			Comment:               optionalText(a.Comment),
		}
		if a.KeptTooling != nil {
			kept := a.KeptTooling
			out.Attestation.KeptTooling = &kept
		}
	}
	if r.UnusedTooling != nil {
		unused := make([]gen.UnusedTooling, len(r.UnusedTooling))
		for i, u := range r.UnusedTooling {
			unused[i] = gen.UnusedTooling{Key: u.Key, Kind: gen.UnusedToolingKind(u.Kind), LastUsedAt: u.LastUsedAt}
		}
		out.UnusedTooling = &unused
	}
	return out
}

// agentOf is how the API shows an agent.
func agentOf(a *inventory.Agent) gen.Agent {
	out := gen.Agent{
		Id:                  a.ID,
		Slug:                a.Slug,
		Name:                a.Name,
		Description:         a.Description,
		Kind:                gen.AgentKind(a.Kind),
		Source:              gen.AgentSource(a.Source),
		Vendor:              optionalText(a.Vendor),
		Framework:           optionalText(a.Framework),
		DeploymentLocation:  optionalText(a.DeploymentLocation),
		Environments:        listOf(a.Environments),
		RiskTier:            gen.RiskTier(a.RiskTier),
		AiActClassification: gen.AiActClassification(a.AIActClassification),
		DataCategories:      listOf(a.DataCategories),
		UseCaseId:           a.UseCaseID,
		LifecycleState:      gen.LifecycleState(a.LifecycleState),
		RunState:            gen.Running,
		Coverage:            gen.CoverageLevel(a.Coverage),
		Labels:              gen.Labels(a.Labels),
		HaltMode:            gen.HaltMode(a.HaltMode),
		DrillEligible:       a.DrillEligible,
		PrimaryOwner:        personOf(a.PrimaryOwner),
		Delegates:           make([]gen.PrincipalRef, len(a.Delegates)),
		CreatedBy:           personOf(a.CreatedBy),
		CreatedAt:           a.CreatedAt,
		UpdatedAt:           a.UpdatedAt,
		ActivatedAt:         a.ActivatedAt,
		RetiredAt:           a.RetiredAt,
	}
	if a.Halted {
		out.RunState = gen.Halted
	}
	for i, d := range a.Delegates {
		out.Delegates[i] = personOf(d)
	}
	if a.Suspension != nil {
		out.Suspension = &gen.Suspension{
			From:   gen.SuspensionFrom(a.Suspension.From),
			Reason: gen.SuspensionReason(a.Suspension.Reason),
			At:     a.Suspension.At,
		}
	}
	if a.Harness != nil {
		out.Harness = &gen.Harness{Description: a.Harness.Description}
	}
	if a.PendingTransfer != nil {
		t := transferOf(a.PendingTransfer)
		out.PendingOwnershipTransfer = &t
	}
	return out
}

// assignmentOf is how the API shows an owner assignment.
func assignmentOf(a *inventory.Assignment) gen.OwnerAssignment {
	out := gen.OwnerAssignment{
		Id:         a.ID,
		Principal:  personOf(a.Principal),
		Role:       gen.OwnerAssignmentRole(a.Role),
		AssignedBy: personOf(a.AssignedBy),
		AssignedAt: a.AssignedAt,
		EndedAt:    a.EndedAt,
		EndReason:  optionalText(a.EndReason),
	}
	if a.EndedBy != nil {
		p := personOf(*a.EndedBy)
		out.EndedBy = &p
	}
	return out
}

// transferOf is how the API shows an ownership transfer.
func transferOf(t *inventory.Transfer) gen.OwnershipTransfer {
	return gen.OwnershipTransfer{
		Id:          t.ID,
		AgentId:     t.AgentID,
		From:        personOf(t.From),
		To:          personOf(t.To),
		RequestedBy: personOf(t.RequestedBy),
		RequestedAt: t.RequestedAt,
		Status:      gen.OwnershipTransferStatus(t.Status),
		DecidedAt:   t.DecidedAt,
	}
}

// useCaseOf is how the API shows a use case.
func useCaseOf(uc *inventory.UseCase) gen.UseCase {
	return gen.UseCase{
		Id:                    uc.ID,
		Title:                 uc.Title,
		Description:           uc.Description,
		BusinessJustification: uc.BusinessJustification,
		DataCategories:        listOf(uc.DataCategories),
		AffectedPersons:       optionalText(uc.AffectedPersons),
		AiActClassification:   gen.AiActClassification(uc.AIActClassification),
		Conditions:            optionalText(uc.Conditions),
		Status:                gen.UseCaseStatus(uc.Status),
		CreatedBy:             personOf(uc.CreatedBy),
		CreatedAt:             uc.CreatedAt,
		UpdatedAt:             uc.UpdatedAt,
	}
}

// personOf is how the API shows a principal that a resource names.
func personOf(p inventory.Person) gen.PrincipalRef {
	return gen.PrincipalRef{Id: p.ID, DisplayName: optionalText(p.DisplayName), Status: gen.PrincipalRefStatus(p.Status)}
}

// optionalText leaves out an empty text.
func optionalText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// listOf shows a missing list as an empty one.
func listOf(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// value reads an optional parameter, empty when absent.
func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
