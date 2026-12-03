package rest

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// The operations of agents' credentials (plan P1-05, step 3). The
// credentials service checks the caller itself, as one of the agent's
// owners or not, so that a token's scopes and a break-glass session's limits
// apply wherever it is called.

// credentialsCaller returns the caller of an operation of the credentials.
func (s Server) credentialsCaller(ctx context.Context) (*auth.Principal, error) {
	if s.credentials == nil {
		return nil, problem.New(problem.Internal, "")
	}
	p := auth.PrincipalFrom(ctx)
	if p == nil {
		return nil, problem.New(problem.Unauthenticated, "this operation needs a session or an API token")
	}
	return p, nil
}

// credentialsError answers a refusal of the credentials with its problem;
// any other error is internal, and its cause goes to the log only.
func credentialsError(err error) error {
	var r *agentid.Refusal
	if !errors.As(err, &r) {
		return err
	}
	switch r.Kind {
	case agentid.Invalid:
		return problem.New(problem.BadRequest, r.Detail)
	case agentid.NotFound:
		return problem.New(problem.NotFound, r.Detail)
	case agentid.Forbidden:
		return problem.New(problem.Forbidden, r.Detail)
	case agentid.Conflict:
		return problem.New(problem.Conflict, r.Detail)
	default:
		return err
	}
}

// keyInput is the public key that a request gives.
func keyInput(jwk *gen.CredentialJwk, pem *string) agentid.KeyInput {
	in := agentid.KeyInput{PEM: pem}
	if jwk != nil {
		in.JWK = *jwk
	}
	return in
}

// ListAgentCredentials lists a page of an agent's credentials, newest first.
func (s Server) ListAgentCredentials(ctx context.Context, request gen.ListAgentCredentialsRequestObject) (gen.ListAgentCredentialsResponseObject, error) {
	p, err := s.credentialsCaller(ctx)
	if err != nil {
		return nil, err
	}
	size, err := PageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	var before *uuid.UUID
	if request.Params.Cursor != nil {
		var pos idPosition
		if err := DecodeCursor(*request.Params.Cursor, &pos); err != nil {
			return nil, err
		}
		before = &pos.Before
	}
	creds, more, err := s.credentials.List(ctx, *p, request.Id, before, size)
	if err != nil {
		return nil, credentialsError(err)
	}
	res := gen.ListAgentCredentials200JSONResponse{Credentials: make([]gen.Credential, len(creds))}
	for i := range creds {
		res.Credentials[i] = credentialOf(&creds[i])
	}
	if more {
		next, err := EncodeCursor(idPosition{Before: creds[len(creds)-1].ID})
		if err != nil {
			return nil, err
		}
		res.NextCursor = &next
	}
	return res, nil
}

// RegisterAgentCredential registers a public key as a credential of an agent.
func (s Server) RegisterAgentCredential(ctx context.Context, request gen.RegisterAgentCredentialRequestObject) (gen.RegisterAgentCredentialResponseObject, error) {
	p, err := s.credentialsCaller(ctx)
	if err != nil {
		return nil, err
	}
	if request.Body == nil {
		return nil, problem.New(problem.BadRequest, "the request needs a body")
	}
	b := request.Body
	c, err := s.credentials.Register(ctx, *p, request.Id, keyInput(b.Jwk, b.Pem), string(b.Environment), b.ExpiresAt)
	if err != nil {
		return nil, credentialsError(err)
	}
	return gen.RegisterAgentCredential201JSONResponse(credentialOf(c)), nil
}

// RevokeAgentCredential revokes a credential of an agent.
func (s Server) RevokeAgentCredential(ctx context.Context, request gen.RevokeAgentCredentialRequestObject) (gen.RevokeAgentCredentialResponseObject, error) {
	p, err := s.credentialsCaller(ctx)
	if err != nil {
		return nil, err
	}
	c, err := s.credentials.Revoke(ctx, *p, request.Id, request.Thumbprint)
	if err != nil {
		return nil, credentialsError(err)
	}
	return gen.RevokeAgentCredential200JSONResponse(credentialOf(c)), nil
}

// RotateAgentCredential replaces a credential of an agent with a new key.
func (s Server) RotateAgentCredential(ctx context.Context, request gen.RotateAgentCredentialRequestObject) (gen.RotateAgentCredentialResponseObject, error) {
	p, err := s.credentialsCaller(ctx)
	if err != nil {
		return nil, err
	}
	if request.Body == nil {
		return nil, problem.New(problem.BadRequest, "the request needs a body")
	}
	b := request.Body
	c, err := s.credentials.Rotate(ctx, *p, request.Id, request.Thumbprint, keyInput(b.Jwk, b.Pem), b.ExpiresAt)
	if err != nil {
		return nil, credentialsError(err)
	}
	return gen.RotateAgentCredential201JSONResponse(credentialOf(c)), nil
}

// credentialOf is a credential as the API answers it.
func credentialOf(c *agentid.Credential) gen.Credential {
	out := gen.Credential{
		Thumbprint:  c.Thumbprint,
		Algorithm:   gen.CredentialAlgorithm(c.Algorithm),
		Environment: gen.CredentialEnvironment(c.Environment),
		Status:      gen.CredentialStatus(c.Status),
		PublicJwk:   c.PublicJWK,
		CreatedAt:   c.CreatedAt,
		CreatedBy:   credentialActor(c.CreatedBy),
		ExpiresAt:   c.ExpiresAt,
		RevokedAt:   c.RevokedAt,
		LastUsedAt:  c.LastUsedAt,
	}
	if c.RevokedBy != nil {
		by := credentialActor(*c.RevokedBy)
		out.RevokedBy = &by
	}
	if c.RevocationReason != "" {
		reason := gen.CredentialRevocationReason(c.RevocationReason)
		out.RevocationReason = &reason
	}
	return out
}

// credentialActor is who registered or revoked a credential, as the API
// names them.
func credentialActor(a agentid.Actor) gen.Actor {
	return gen.Actor{Type: gen.ActorType(a.Type), Id: &a.ID, DisplayName: &a.DisplayName}
}
