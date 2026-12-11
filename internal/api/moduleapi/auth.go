package moduleapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/agentid"
)

// Caller is the authenticated caller of the module API: an enforcement point
// acting as its agent, or an instance of another module (contracts, section
// 4.2), as its access token describes it.
type Caller struct {
	// Identity is the caller's SPIFFE ID:
	// spiffe://<trust domain>/agent/<agent ID> or .../module/<module ID>.
	Identity string
	// Kind is agent or module, and ID the agent's ID or the module's.
	Kind string
	ID   uuid.UUID
	// Environment is that of the credential that obtained the token.
	Environment string
	// StateVersion is the version of the governance state when the token
	// was issued.
	StateVersion int64
	// TokenID is the token's jti, and ExpiresAt when it expires.
	TokenID   string
	ExpiresAt time.Time
}

// Authenticator verifies the access token that every call carries in its
// Authorization header. Plan P1-05 issues and verifies the tokens; P1-07 adds
// the caller's scope and ends a Watch stream when its token expires (CORE-1).
type Authenticator interface {
	// Authenticate returns the caller, or an error when the call carries no
	// token, or one that is not accepted, which wraps ErrUnavailable when it
	// cannot verify tokens now.
	Authenticate(ctx context.Context, header http.Header) (*Caller, error)
}

// ErrUnavailable is an authenticator that cannot verify tokens now: the
// call is refused as UNAVAILABLE, which a client retries, rather than
// UNAUTHENTICATED.
var ErrUnavailable = errors.New("the module API cannot verify access tokens now")

// TokenVerifier verifies the core's access tokens, as *agentid.Verifier
// does.
type TokenVerifier interface {
	Verify(token string) (*agentid.AccessToken, error)
}

// Tokens authenticates a call by the access token that the core issued for
// the module API, which its Authorization header carries as a Bearer token
// (RFC 6750, section 2.1), in one header only.
type Tokens struct {
	Verifier TokenVerifier
}

// errNoBearer is a call without one Bearer token.
var errNoBearer = errors.New("the call carries no Bearer token")

// Authenticate implements Authenticator. While the verifier cannot answer
// for its keys, the error wraps ErrUnavailable: the replica never verifies
// with keys that its JWKS would not serve (the review's decision on question
// 5 of plan P1-05).
func (t Tokens) Authenticate(_ context.Context, header http.Header) (*Caller, error) {
	values := header.Values("Authorization")
	if len(values) != 1 {
		return nil, errNoBearer
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		return nil, errNoBearer
	}
	at, err := t.Verifier.Verify(token)
	switch {
	case errors.Is(err, agentid.ErrKeysUnavailable):
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	case err != nil:
		return nil, err
	}
	return &Caller{
		Identity: at.Subject, Kind: at.Kind, ID: at.ClientID, Environment: at.Environment,
		StateVersion: at.StateVersion, TokenID: at.ID, ExpiresAt: at.ExpiresAt,
	}, nil
}

type callerKey struct{}

// CallerFrom returns the caller of the call that ctx belongs to.
func CallerFrom(ctx context.Context) *Caller {
	c, _ := ctx.Value(callerKey{}).(*Caller)
	return c
}
