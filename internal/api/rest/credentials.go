package rest

import (
	"context"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
)

// The operations of agents' credentials (plan P1-05, step 3).

// ListAgentCredentials lists a page of an agent's credentials.
func (Server) ListAgentCredentials(context.Context, gen.ListAgentCredentialsRequestObject) (gen.ListAgentCredentialsResponseObject, error) {
	return nil, notBuilt()
}

// RegisterAgentCredential registers a public key as a credential of an agent.
func (Server) RegisterAgentCredential(context.Context, gen.RegisterAgentCredentialRequestObject) (gen.RegisterAgentCredentialResponseObject, error) {
	return nil, notBuilt()
}

// RevokeAgentCredential revokes a credential of an agent.
func (Server) RevokeAgentCredential(context.Context, gen.RevokeAgentCredentialRequestObject) (gen.RevokeAgentCredentialResponseObject, error) {
	return nil, notBuilt()
}

// RotateAgentCredential replaces a credential of an agent with a new key.
func (Server) RotateAgentCredential(context.Context, gen.RotateAgentCredentialRequestObject) (gen.RotateAgentCredentialResponseObject, error) {
	return nil, notBuilt()
}
