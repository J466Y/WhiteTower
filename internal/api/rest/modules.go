package rest

import (
	"context"
	"errors"
	"net/http"
	"os"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/modules"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// The operations of modules, their manifests and their credentials (plan
// P1-07.1, step 3). The registry and the credentials check the caller
// themselves, so that a token's scopes, a break-glass session's limits and
// the refusals of service accounts apply wherever they are called.

// modulesCaller returns the caller of an operation of the modules.
func (s Server) modulesCaller(ctx context.Context) (*auth.Principal, error) {
	if s.modules == nil || s.credentials == nil {
		return nil, problem.New(problem.Internal, "")
	}
	p := auth.PrincipalFrom(ctx)
	if p == nil {
		return nil, problem.New(problem.Unauthenticated, "this operation needs a session or an API token")
	}
	return p, nil
}

// modulesError answers a refusal of the registry with its problem, and a
// body that is too large or too slow with theirs; any other error is
// internal, and its cause goes to the log only.
func modulesError(err error) error {
	switch {
	case errors.As(err, new(*http.MaxBytesError)):
		return problem.New(problem.PayloadTooLarge, "the request body is larger than the server accepts")
	case errors.Is(err, os.ErrDeadlineExceeded):
		return problem.New(problem.BadRequest, "the manifest did not arrive within 30 seconds")
	}
	var r *modules.Refusal
	if !errors.As(err, &r) {
		return err
	}
	switch r.Kind {
	case modules.Invalid:
		return problem.New(problem.BadRequest, r.Detail)
	case modules.TooLarge:
		return problem.New(problem.PayloadTooLarge, r.Detail)
	case modules.NotFound:
		return problem.New(problem.NotFound, r.Detail)
	case modules.Forbidden:
		return problem.New(problem.Forbidden, r.Detail)
	case modules.Conflict:
		return problem.New(problem.Conflict, r.Detail)
	default:
		return err
	}
}

// pagePosition reads the position of a page from its cursor.
func pagePosition(cursor *string) (*uuid.UUID, error) {
	if cursor == nil {
		return nil, nil
	}
	var pos idPosition
	if err := DecodeCursor(*cursor, &pos); err != nil {
		return nil, err
	}
	return &pos.Before, nil
}

// pageCursor is the cursor of the page after the one that ends with last,
// when more follow.
func pageCursor(more bool, last uuid.UUID) (*string, error) {
	if !more {
		return nil, nil
	}
	next, err := EncodeCursor(idPosition{Before: last})
	if err != nil {
		return nil, err
	}
	return &next, nil
}

// ListModules lists a page of the modules, newest first.
func (s Server) ListModules(ctx context.Context, request gen.ListModulesRequestObject) (gen.ListModulesResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	pos, err := pagePosition(request.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var status *string
	if request.Params.Status != nil {
		v := string(*request.Params.Status)
		status = &v
	}
	list, more, err := s.modules.List(ctx, *p, status, pos, size)
	if err != nil {
		return nil, modulesError(err)
	}
	res := gen.ListModules200JSONResponse{Modules: make([]gen.Module, len(list))}
	for i := range list {
		res.Modules[i] = moduleOf(&list[i])
	}
	if len(list) > 0 {
		if res.NextCursor, err = pageCursor(more, list[len(list)-1].ID); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// RegisterModule registers a module with its first manifest. yamlRequest has
// checked the body's type and bounded how long the client takes to send it;
// the registry reads it.
func (s Server) RegisterModule(ctx context.Context, request gen.RegisterModuleRequestObject) (gen.RegisterModuleResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	if request.Body == nil {
		return nil, problem.New(problem.BadRequest, "the request needs a body")
	}
	mod, man, err := s.modules.Register(ctx, *p, request.Body)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.RegisterModule201JSONResponse{Module: moduleOf(mod), Manifest: manifestOf(man)}, nil
}

// GetModule returns a module.
func (s Server) GetModule(ctx context.Context, request gen.GetModuleRequestObject) (gen.GetModuleResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	mod, err := s.modules.Get(ctx, *p, request.Id)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.GetModule200JSONResponse(moduleOf(mod)), nil
}

// RevokeModule revokes a module, its manifests and its credentials.
func (s Server) RevokeModule(ctx context.Context, request gen.RevokeModuleRequestObject) (gen.RevokeModuleResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	mod, err := s.modules.Revoke(ctx, *p, request.Id)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.RevokeModule200JSONResponse(moduleOf(mod)), nil
}

// ListModuleManifests lists a page of a module's manifests, the latest
// upload first.
func (s Server) ListModuleManifests(ctx context.Context, request gen.ListModuleManifestsRequestObject) (gen.ListModuleManifestsResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	pos, err := pagePosition(request.Params.Cursor)
	if err != nil {
		return nil, err
	}
	list, more, err := s.modules.ListManifests(ctx, *p, request.Id, pos, size)
	if err != nil {
		return nil, modulesError(err)
	}
	res := gen.ListModuleManifests200JSONResponse{Manifests: make([]gen.ModuleManifest, len(list))}
	for i := range list {
		res.Manifests[i] = manifestOf(&list[i])
	}
	if len(list) > 0 {
		if res.NextCursor, err = pageCursor(more, list[len(list)-1].ID); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// UploadModuleManifest uploads a new manifest of a module. yamlRequest has
// checked the body's type and bounded how long the client takes to send it.
func (s Server) UploadModuleManifest(ctx context.Context, request gen.UploadModuleManifestRequestObject) (gen.UploadModuleManifestResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	if request.Body == nil {
		return nil, problem.New(problem.BadRequest, "the request needs a body")
	}
	man, err := s.modules.Upload(ctx, *p, request.Id, request.Body)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.UploadModuleManifest201JSONResponse(manifestOf(man)), nil
}

// GetModuleManifest returns a module's manifest, with its canonical JSON.
func (s Server) GetModuleManifest(ctx context.Context, request gen.GetModuleManifestRequestObject) (gen.GetModuleManifestResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	man, err := s.modules.GetManifest(ctx, *p, request.Id, request.ManifestId)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.GetModuleManifest200JSONResponse(manifestOf(man)), nil
}

// ApproveModuleManifest approves a pending manifest of a module.
func (s Server) ApproveModuleManifest(ctx context.Context, request gen.ApproveModuleManifestRequestObject) (gen.ApproveModuleManifestResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	man, err := s.modules.Approve(ctx, *p, request.Id, request.ManifestId)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.ApproveModuleManifest200JSONResponse(manifestOf(man)), nil
}

// DeclineModuleManifest declines a pending manifest of a module.
func (s Server) DeclineModuleManifest(ctx context.Context, request gen.DeclineModuleManifestRequestObject) (gen.DeclineModuleManifestResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	man, err := s.modules.Decline(ctx, *p, request.Id, request.ManifestId)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.DeclineModuleManifest200JSONResponse(manifestOf(man)), nil
}

// RetireModuleManifest retires an approved manifest of a module.
func (s Server) RetireModuleManifest(ctx context.Context, request gen.RetireModuleManifestRequestObject) (gen.RetireModuleManifestResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	man, err := s.modules.Retire(ctx, *p, request.Id, request.ManifestId)
	if err != nil {
		return nil, modulesError(err)
	}
	return gen.RetireModuleManifest200JSONResponse(manifestOf(man)), nil
}

// ListModuleCredentials lists a page of a module's credentials, newest
// first.
func (s Server) ListModuleCredentials(ctx context.Context, request gen.ListModuleCredentialsRequestObject) (gen.ListModuleCredentialsResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	pos, err := pagePosition(request.Params.Cursor)
	if err != nil {
		return nil, err
	}
	creds, more, err := s.credentials.ListForModule(ctx, *p, request.Id, pos, size)
	if err != nil {
		return nil, credentialsError(err)
	}
	res := gen.ListModuleCredentials200JSONResponse{Credentials: make([]gen.Credential, len(creds))}
	for i := range creds {
		res.Credentials[i] = credentialOf(&creds[i])
	}
	if len(creds) > 0 {
		if res.NextCursor, err = pageCursor(more, creds[len(creds)-1].ID); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// RegisterModuleCredential registers a public key as a credential of a
// module.
func (s Server) RegisterModuleCredential(ctx context.Context, request gen.RegisterModuleCredentialRequestObject) (gen.RegisterModuleCredentialResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	if request.Body == nil {
		return nil, problem.New(problem.BadRequest, "the request needs a body")
	}
	b := request.Body
	c, err := s.credentials.RegisterForModule(ctx, *p, request.Id, keyInput(b.Jwk, b.Pem), string(b.Environment), b.ExpiresAt)
	if err != nil {
		return nil, credentialsError(err)
	}
	return gen.RegisterModuleCredential201JSONResponse(credentialOf(c)), nil
}

// RevokeModuleCredential revokes a credential of a module.
func (s Server) RevokeModuleCredential(ctx context.Context, request gen.RevokeModuleCredentialRequestObject) (gen.RevokeModuleCredentialResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	c, err := s.credentials.RevokeForModule(ctx, *p, request.Id, request.Thumbprint)
	if err != nil {
		return nil, credentialsError(err)
	}
	return gen.RevokeModuleCredential200JSONResponse(credentialOf(c)), nil
}

// RotateModuleCredential replaces a credential of a module with a new key.
func (s Server) RotateModuleCredential(ctx context.Context, request gen.RotateModuleCredentialRequestObject) (gen.RotateModuleCredentialResponseObject, error) {
	p, err := s.modulesCaller(ctx)
	if err != nil {
		return nil, err
	}
	if request.Body == nil {
		return nil, problem.New(problem.BadRequest, "the request needs a body")
	}
	b := request.Body
	c, err := s.credentials.RotateForModule(ctx, *p, request.Id, request.Thumbprint, keyInput(b.Jwk, b.Pem), b.ExpiresAt)
	if err != nil {
		return nil, credentialsError(err)
	}
	return gen.RotateModuleCredential201JSONResponse(credentialOf(c)), nil
}

// moduleOf is a module as the API answers it.
func moduleOf(m *modules.Module) gen.Module {
	return gen.Module{
		Id: m.ID, Slug: m.Slug, Identity: gen.ModuleIdentity(m.Identity), Agents: gen.ModuleAgents(m.Agents),
		Status: gen.ModuleStatus(m.Status), RegisteredAt: m.RegisteredAt, RegisteredBy: moduleActor(m.RegisteredBy),
		ApprovedAt: m.ApprovedAt, ApprovedBy: moduleActorOf(m.ApprovedBy),
		RevokedAt: m.RevokedAt, RevokedBy: moduleActorOf(m.RevokedBy),
	}
}

// manifestOf is a manifest as the API answers it, with its canonical JSON
// when the registry returned it.
func manifestOf(m *modules.Manifest) gen.ModuleManifest {
	caps := make([]gen.ModuleManifestCapabilities, len(m.Capabilities))
	for i, c := range m.Capabilities {
		caps[i] = gen.ModuleManifestCapabilities(c)
	}
	out := gen.ModuleManifest{
		Id: m.ID, ModuleId: m.ModuleID, Sha256: m.SHA256, Version: m.Version, DisplayName: m.DisplayName,
		Vendor: m.Vendor, Capabilities: caps, ContractVersions: m.ContractVersions, Emits: m.Emits,
		Status: gen.ModuleManifestStatus(m.Status), UploadedAt: m.UploadedAt, UploadedBy: moduleActor(m.UploadedBy),
		DecidedAt: m.DecidedAt, DecidedBy: moduleActorOf(m.DecidedBy),
		RetiredAt: m.RetiredAt, RetiredBy: moduleActorOf(m.RetiredBy),
	}
	if m.Canonical != nil {
		text := string(m.Canonical)
		out.Canonical = &text
	}
	return out
}

// moduleActor is who changed a module or a manifest, as the API names them.
func moduleActor(a modules.Actor) gen.Actor {
	return gen.Actor{Type: gen.ActorType(a.Type), Id: &a.ID, DisplayName: &a.DisplayName}
}

// moduleActorOf is moduleActor of someone a module or a manifest may name.
func moduleActorOf(a *modules.Actor) *gen.Actor {
	if a == nil {
		return nil
	}
	out := moduleActor(*a)
	return &out
}
