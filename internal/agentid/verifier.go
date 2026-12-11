package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/platform/clock"
)

// The verifier of the access tokens that the module API takes (plan P1-05,
// step 6; contracts, section 4.2). It reads nothing but the replica's
// memory: the keys of its JWKS, which are keys that it holds, and the
// credentials revoked within revokedWindow, whose live tokens it refuses
// (the review's decisions on questions 4 and 5). It checks, in order:
//
//  1. the size, then the replica's key set, which must be able to answer
//     for its keys, as the JWKS must;
//  2. the protected header, against its allow-list: alg ES256, typ at+jwt,
//     and a kid of the replica's JWKS;
//  3. the signature, with that key;
//  4. the claims: the issuer, the module API as the only audience, the
//     times, a SPIFFE subject in the trust domain that the client ID and
//     the agent ID repeat, the environment, the state version, the jti, a
//     credential that is not revoked, and no act or may_act claim, which
//     only Phase 2's delegated tokens may define.

// MaxTokenBytes bounds an access token: the core's take about 900 bytes.
const MaxTokenBytes = 4 << 10

// ErrTokenRefused is an access token that the verifier does not accept. The
// module API answers UNAUTHENTICATED, whatever the reason.
var ErrTokenRefused = errors.New("the access token is not accepted")

// refusedToken refuses a token for a reason of the core's own words.
func refusedToken(reason string) error { return fmt.Errorf("%w: %s", ErrTokenRefused, reason) }

// VerifierOptions are what the verifier needs from the rest of the core.
type VerifierOptions struct {
	// Keys holds the keys that verify the tokens, and the credentials
	// revoked recently.
	Keys *KeySet
	// Clock decides every expiry.
	Clock clock.Clock
	// Issuer is the issuer identifier, the machine listener's URL.
	Issuer string
	// TrustDomain is the trust domain of the tokens' SPIFFE subjects.
	TrustDomain string
}

// Verifier verifies the access tokens of the module API.
type Verifier struct {
	keys     *KeySet
	clk      clock.Clock
	issuer   string
	audience string
	spiffe   string // the subjects' prefix: spiffe://<trust domain>/
}

// NewVerifier returns the verifier of the module API's access tokens.
func NewVerifier(opts VerifierOptions) *Verifier {
	return &Verifier{
		keys: opts.Keys, clk: opts.Clock, issuer: opts.Issuer, audience: ModuleAPI(opts.Issuer),
		spiffe: "spiffe://" + opts.TrustDomain + "/",
	}
}

// AccessToken is an access token that the verifier accepted, as its claims
// describe its holder.
type AccessToken struct {
	// Subject is the holder's SPIFFE ID.
	Subject string
	// Kind is agent or module.
	Kind string
	// ClientID is the agent's ID or the module's.
	ClientID uuid.UUID
	// Environment is the environment of the credential that obtained the
	// token.
	Environment string
	// StateVersion is the version of the governance state at issuance.
	StateVersion int64
	// ID is the token's jti.
	ID string
	// ExpiresAt is when the token expires.
	ExpiresAt time.Time
}

// Verify verifies an access token for the module API. A token that it does
// not accept wraps ErrTokenRefused; while the replica cannot answer for its
// keys, every token gets an error that wraps ErrKeysUnavailable.
func (v *Verifier) Verify(token string) (*AccessToken, error) {
	if len(token) > MaxTokenBytes {
		return nil, refusedToken("the token is too long")
	}
	trust, err := v.keys.verification()
	if err != nil {
		return nil, err
	}
	h, err := readHeader(token)
	switch {
	case err != nil:
		return nil, refusedToken("the token's protected header is not one of the form accepted")
	case h.alg != string(jose.ES256), !mediaType(h.typ, accessTokenType):
		return nil, refusedToken("the token's alg or typ is not an access token's")
	}
	key, known := trust.verifiers[h.kid]
	if !known {
		return nil, refusedToken("the token's kid is not a key of this replica's JWKS")
	}
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, refusedToken("the token is not a JWS that go-jose accepts")
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, refusedToken("the token's signature does not verify")
	}
	members, err := objectMembers(payload)
	if err != nil {
		return nil, refusedToken("the token's claims are not a JSON object of the form accepted")
	}
	return v.check(claims(members), trust.revoked)
}

// check checks the claims of a token whose signature verified.
func (v *Verifier) check(c claims, revoked map[string]bool) (*AccessToken, error) {
	now := v.clk.Now()
	if c.has("act") || c.has("may_act") {
		return nil, refusedToken("the token carries a delegation")
	}
	if iss, _ := c.str("iss"); iss != v.issuer {
		return nil, refusedToken("the token's issuer is not the core")
	}
	if aud, _ := c.str("aud"); aud != v.audience {
		return nil, refusedToken("the token is not for the module API")
	}
	exp, expGiven := c.date("exp")
	iat, iatGiven := c.date("iat")
	switch {
	case !expGiven || !iatGiven:
		return nil, refusedToken("the token's exp or iat is missing or malformed")
	case !now.Before(exp):
		return nil, refusedToken("the token has expired")
	case iat.Sub(now) > clockSkew, !exp.After(iat), exp.Sub(iat) > maxTokenLifetime:
		return nil, refusedToken("the token's times are not those of a token the core issues")
	}
	at := &AccessToken{ExpiresAt: exp}
	sub, _ := c.str("sub")
	kind, rest, _ := strings.Cut(strings.TrimPrefix(sub, v.spiffe), "/")
	id, ok := canonicalUUID(rest)
	switch {
	case !strings.HasPrefix(sub, v.spiffe), kind != "agent" && kind != "module", !ok:
		return nil, refusedToken("the token's subject is not an identity of the trust domain")
	}
	at.Subject, at.Kind, at.ClientID = sub, kind, id
	if clientID, _ := c.str("client_id"); clientID != id.String() {
		return nil, refusedToken("the token's client_id is not its subject's")
	}
	agentID, agentGiven := c.str("wt_agent_id")
	if (kind == "agent") != (agentGiven && agentID == id.String()) || (kind == "module" && c.has("wt_agent_id")) {
		return nil, refusedToken("the token's wt_agent_id does not match its subject")
	}
	if at.Environment, _ = c.str("wt_env"); !slices.Contains(environments, at.Environment) {
		return nil, refusedToken("the token's environment is not one the core knows")
	}
	raw := c["wt_state_version"]
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' || json.Unmarshal(raw, &at.StateVersion) != nil {
		return nil, refusedToken("the token's state version is missing or malformed")
	}
	jti, _ := c.str("jti")
	if _, ok := canonicalUUID(jti); !ok {
		return nil, refusedToken("the token's jti is not one the core writes")
	}
	at.ID = jti
	switch credential, _ := c.str("wt_credential"); {
	case !isThumbprint(credential):
		return nil, refusedToken("the token names no credential")
	case revoked[credential]:
		return nil, refusedToken("the token's credential is revoked")
	}
	return at, nil
}
