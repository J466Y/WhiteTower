package agentid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/J466Y/WhiteTower/internal/agentid/agentiddb"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/govstate"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/jobs"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/logging"
)

// The issuance of access tokens (plan P1-05, steps 4 to 6; ADR-0010): the
// client credentials grant, with private_key_jwt, for the module API as
// resource (contracts, section 4.2). An issuance runs in one transaction, at
// read committed, which takes no lock that a halt takes (the review's
// decisions on the gate and on the replay cache):
//
//  1. the assertion's jti, inserted per client, so that it is used up
//     whatever the gate then decides; a replay is refused, and recorded
//     once per jti;
//  2. the gate: one plain read of the credential, of its holder's
//     governance state and of the fleet's, and of the governance head's
//     committed version, which waits for no lock, and sees every halt
//     committed before it;
//  3. the token, signed with the replica's active key, and its event.
//
// The token's lifetime is the window of a halt that commits during the
// request (the design of the halt path, decision 5): halts are enforced
// through the watch stream, never through tokens. A revoked credential's
// live tokens are refused by every verifier of the core (the review's
// decision on question 4).

const (
	// moduleAPIPath follows the issuer in the module API's resource
	// identifier, with no contract version (contracts, section 4.2).
	moduleAPIPath = "/module-api"
	// touchEvery is how often, at most, the endpoint records a credential's
	// last use, which coverage C1 reads.
	touchEvery = time.Hour
	// touchTimeout bounds that write, which runs after the issuance commits.
	touchTimeout = time.Second
	// cleanupEvery is how often the leader deletes the used assertions that
	// expired, and cleanupBatch how many it deletes per transaction at most.
	cleanupEvery = time.Minute
	cleanupBatch = 10_000
)

// ModuleAPI returns the module API's resource identifier: the issuer
// followed by /module-api.
func ModuleAPI(issuer string) string { return issuer + moduleAPIPath }

// ErrUnauthorizedClient is a client that the governance gate refuses a token
// for the resource asked: the token endpoint answers unauthorized_client,
// whatever the reason, which the audit log records.
var ErrUnauthorizedClient = errors.New("governance does not allow this client a token for this resource")

// TokensOptions are what the issuance of access tokens needs from the rest
// of the core.
type TokensOptions struct {
	// DB holds the credentials, the replay cache and the governance state.
	DB *db.DB
	// Clock dates every token and decides every expiry.
	Clock clock.Clock
	// Writer records the audit event of every issuance and refusal.
	Writer *audit.Writer
	// Keys signs the tokens with the replica's active key.
	Keys *KeySet
	// Issuer is the issuer identifier, the machine listener's URL.
	Issuer string
	// TrustDomain is the trust domain of the tokens' SPIFFE subjects.
	TrustDomain string
	// Lifetime is how long a token is valid, at most 15 minutes.
	Lifetime time.Duration
	// Resources are the resources, besides the module API, for which an
	// agent that may act gets tokens. The MVP serves none: only tests set
	// them (the review's decision on question 3).
	Resources []string
	Logger    *slog.Logger
}

// Tokens issues access tokens.
type Tokens struct {
	db          *db.DB
	clk         clock.Clock
	writer      *audit.Writer
	keys        *KeySet
	issuer      string
	trustDomain string
	lifetime    time.Duration
	moduleAPI   string
	resources   []string
	logger      *slog.Logger
}

// NewTokens returns the issuance of access tokens. A lifetime longer than
// 15 minutes is refused: a retired key stays published for that long.
func NewTokens(opts TokensOptions) (*Tokens, error) {
	if opts.Lifetime <= 0 || opts.Lifetime > maxTokenLifetime {
		return nil, fmt.Errorf("a token lifetime of %s: want more than 0 and at most %s", opts.Lifetime, maxTokenLifetime)
	}
	return &Tokens{
		db: opts.DB, clk: opts.Clock, writer: opts.Writer, keys: opts.Keys, issuer: opts.Issuer,
		trustDomain: opts.TrustDomain, lifetime: opts.Lifetime, moduleAPI: ModuleAPI(opts.Issuer),
		resources: slices.Clone(opts.Resources), logger: opts.Logger,
	}, nil
}

// Serves reports whether the core issues tokens for resource.
func (t *Tokens) Serves(resource string) bool {
	return resource == t.moduleAPI || slices.Contains(t.resources, resource)
}

// Available returns an error that wraps ErrKeysUnavailable while the replica
// cannot sign tokens, which it knows from memory.
func (t *Tokens) Available() error {
	_, err := t.keys.Signer()
	return err
}

// Client is an agent or a module whose client assertion's signature was
// verified. Its claims are not checked yet.
type Client struct {
	// ID is the client ID: the agent's ID or the module's.
	ID uuid.UUID
	// Kind is agent or module.
	Kind       string
	credential uuid.UUID
	thumbprint string
	lastUsed   *time.Time
	claims     claims
}

// holder is the client as the credentials name their holders.
func (c *Client) holder() holder { return holder{kind: c.Kind, id: c.ID} }

// Authenticate reads the credential that the assertion's kid names, of the
// client that it names, in one indexed read, and verifies the assertion's
// signature with its key. A credential that is revoked or expired is
// authenticated still: the gate refuses it, and the audit log records who
// used it. Every refusal wraps ErrInvalidClient.
func (t *Tokens) Authenticate(ctx context.Context, a *Assertion) (*Client, error) {
	row, err := agentiddb.New(t.db).AssertionCredential(ctx, agentiddb.AssertionCredentialParams{
		HolderID: a.ClientID, Thumbprint: a.kid,
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, invalidClient("no credential of the client has the assertion's kid")
	case err != nil:
		return nil, fmt.Errorf("reading the credential: %w", err)
	case row.Algorithm != a.alg:
		return nil, invalidClient("the assertion's alg is not its credential's")
	}
	key, err := storedKey(row.PublicJwk, row.Thumbprint)
	if err != nil {
		return nil, err
	}
	payload, err := a.jws.Verify(key)
	if err != nil {
		return nil, invalidClient("the assertion's signature does not verify")
	}
	members, err := objectMembers(payload)
	if err != nil {
		return nil, invalidClient("the assertion's claims are not a JSON object of the form accepted")
	}
	kind := "agent"
	if row.ModuleID != nil {
		kind = "module"
	}
	return &Client{
		ID: a.ClientID, Kind: kind, credential: row.ID, thumbprint: row.Thumbprint, lastUsed: row.LastUsedAt,
		claims: members,
	}, nil
}

// Token is an access token that the endpoint issued.
type Token struct {
	// AccessToken is the compact JWT.
	AccessToken string
	// ExpiresIn is its lifetime, in seconds.
	ExpiresIn int64
}

// Issue checks the claims of the client's assertion, then issues a token
// for the resource, which Serves accepts, if the gate allows it. A refused
// claim and a replayed assertion wrap ErrInvalidClient, a refusal of the gate
// ErrUnauthorizedClient, and a replica that cannot sign ErrKeysUnavailable.
// Every refusal of a claim, of a replay and of the gate is recorded in the
// audit log, a replay once per jti.
func (t *Tokens) Issue(ctx context.Context, c *Client, resource string) (*Token, error) {
	signer, err := t.keys.Signer()
	if err != nil {
		return nil, err
	}
	now := t.clk.Now()
	reason, jti, exp := checkAssertion(c.claims, t.issuer, now)
	if reason != "" {
		if err := t.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
			return t.recordRefused(ctx, tx, c, resource, reason, jti)
		}); err != nil {
			return nil, err
		}
		return nil, invalidClient("a claim of the assertion is refused: " + reason)
	}
	var token *Token
	var refused error
	err = t.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		token, refused = nil, nil
		q := agentiddb.New(tx)
		fresh, err := q.UseAssertion(ctx, agentiddb.UseAssertionParams{ClientID: c.ID.String(), Jti: jti, ExpiresAt: exp})
		if err != nil {
			return fmt.Errorf("using the assertion: %w", err)
		}
		if fresh == 0 {
			refused = invalidClient("the assertion was used before")
			first, err := q.MarkReplayed(ctx, agentiddb.MarkReplayedParams{ReplayedAt: &now, ClientID: c.ID.String(), Jti: jti})
			if err != nil || first == 0 {
				return err
			}
			return t.recordRefused(ctx, tx, c, resource, "assertion_replayed", jti)
		}
		g, err := q.GateState(ctx, c.credential)
		if err != nil {
			return fmt.Errorf("reading the governance state: %w", err)
		}
		if reason := gate(g, c.Kind, resource == t.moduleAPI, now); reason != "" {
			refused = fmt.Errorf("%w: %s", ErrUnauthorizedClient, reason)
			return t.recordRefused(ctx, tx, c, resource, reason, jti)
		}
		var claimed accessClaims
		if token, claimed, err = t.sign(signer, c, g, resource, now); err != nil {
			return err
		}
		return t.writer.Record(ctx, tx, audit.Event{
			Type: "whitetower.access_token.issued.v1", Subject: c.holder().subject(),
			Data: map[string]any{
				"client": clientOf(c), "thumbprint": c.thumbprint, "resource": resource, "environment": g.Environment,
				"token_id": claimed.ID, "expires_at": time.Unix(claimed.ExpiresAt, 0).UTC().Format(logging.TimeFormat),
				"state_version": g.StateVersion,
			},
		})
	})
	switch {
	case err != nil:
		return nil, err
	case refused != nil:
		return nil, refused
	}
	t.touch(ctx, c, now)
	return token, nil
}

// gate decides, at now, whether a client of the kind given gets a token for
// the module API, or for another resource, from what GateState read. It
// returns the reason of a refusal, as whitetower.access_token.refused.v1
// records it, or none (plan P1-05, step 5, and the review's decision on the
// module API's exception):
//
//   - no token from a revoked credential, nor from one that expires within
//     the second, since a token never outlives its credential;
//   - a module gets them for the module API only, while it is approved;
//   - an agent's lifecycle state, or for a suspended agent the state it was
//     suspended from, decides: an active agent gets them from either
//     credential, a validated or ready one from a non-production credential
//     only, and no other;
//   - the module API then takes nothing more, so that the enforcement point
//     of a halted or suspended agent can acknowledge the halt, deliver its
//     evidence and learn of the release (DC-1);
//   - any other resource needs an agent that is not suspended, and neither
//     the agent nor the fleet halted.
func gate(g agentiddb.GateStateRow, kind string, moduleAPI bool, now time.Time) string {
	switch {
	case g.Status != "active":
		return "credential_revoked"
	case g.ExpiresAt != nil && g.ExpiresAt.Unix() <= now.Unix():
		return "credential_expired"
	}
	if kind == "module" {
		switch {
		case g.ModuleStatus == nil || *g.ModuleStatus != "approved":
			return "module_not_approved"
		case !moduleAPI:
			return "resource"
		}
		return ""
	}
	state := deref(g.LifecycleState)
	suspended := state == "suspended"
	if suspended {
		state = deref(g.SuspendedFrom)
	}
	switch state {
	case "active":
	case "validated", "ready":
		if g.Environment != "non_production" {
			return "environment"
		}
	default:
		return "lifecycle"
	}
	switch {
	case moduleAPI:
		return ""
	case suspended:
		return "suspended"
	case deref(g.RunState) != "running":
		return "halted"
	case g.FleetRunState != "running":
		return "fleet_halted"
	}
	return ""
}

// accessClaims are the claims of an access token (RFC 9068, section 2.2;
// plan P1-05, step 6), in the order the core writes them. An agent's token
// carries its ID, its risk tier and its primary owner's pseudonymous ID; a
// module's carries none of them.
type accessClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	ClientID  string `json:"client_id"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	ID        string `json:"jti"`
	AgentID   string `json:"wt_agent_id,omitempty"`
	// Environment is the credential's.
	Environment string `json:"wt_env"`
	RiskTier    string `json:"wt_risk_tier,omitempty"`
	Owner       string `json:"wt_owner,omitempty"`
	// StateVersion is the governance head's committed version that the
	// gate read.
	StateVersion int64 `json:"wt_state_version"`
	// Credential is the thumbprint of the credential that obtained the
	// token, whose revocation ends it on every verifier of the core.
	Credential string `json:"wt_credential"`
}

// tokenHeader is the protected header of an access token (RFC 9068,
// section 2.1).
type tokenHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// accessTokenType is the typ of an access token.
const accessTokenType = "at+jwt"

// sign makes the client's token for the resource, at now: valid for the
// configured lifetime, and never after its credential expires.
func (t *Tokens) sign(signer keys.Signer, c *Client, g agentiddb.GateStateRow, resource string, now time.Time) (*Token, accessClaims, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, accessClaims{}, fmt.Errorf("generating the token's ID: %w", err)
	}
	iat := now.Unix()
	exp := iat + int64(t.lifetime/time.Second)
	if g.ExpiresAt != nil {
		exp = min(exp, g.ExpiresAt.Unix())
	}
	claimed := accessClaims{
		Issuer: t.issuer, Subject: "spiffe://" + t.trustDomain + "/" + c.Kind + "/" + c.ID.String(), Audience: resource,
		ClientID: c.ID.String(), ExpiresAt: exp, IssuedAt: iat, ID: id.String(), Environment: g.Environment,
		StateVersion: g.StateVersion, Credential: c.thumbprint,
	}
	if c.Kind == "agent" {
		var attrs govstate.Attributes
		if err := json.Unmarshal(g.Attributes, &attrs); err != nil || attrs.RiskTier == "" || attrs.OwnerID == uuid.Nil {
			return nil, accessClaims{}, errors.New("the agent's governance state holds no risk tier or owner")
		}
		claimed.AgentID, claimed.RiskTier, claimed.Owner = c.ID.String(), attrs.RiskTier, attrs.OwnerID.String()
	}
	head, err := json.Marshal(tokenHeader{Alg: signer.Algorithm(), Kid: signer.ID(), Typ: accessTokenType})
	if err != nil {
		return nil, accessClaims{}, fmt.Errorf("encoding the token's header: %w", err)
	}
	body, err := json.Marshal(claimed)
	if err != nil {
		return nil, accessClaims{}, fmt.Errorf("encoding the token's claims: %w", err)
	}
	input := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	signature, err := signer.Sign([]byte(input))
	if err != nil {
		return nil, accessClaims{}, fmt.Errorf("signing the token: %w", err)
	}
	return &Token{AccessToken: input + "." + base64.RawURLEncoding.EncodeToString(signature), ExpiresIn: exp - iat}, claimed, nil
}

// recordRefused records the refusal of a token to a client whose assertion
// was verified, with its reason, and the assertion's jti when it has a valid
// one.
func (t *Tokens) recordRefused(ctx context.Context, tx *db.Tx, c *Client, resource, reason, jti string) error {
	data := map[string]any{"client": clientOf(c), "thumbprint": c.thumbprint, "resource": resource, "reason": reason}
	if jti != "" {
		data["assertion_id"] = jti
	}
	return t.writer.Record(ctx, tx, audit.Event{Type: "whitetower.access_token.refused.v1", Subject: c.holder().subject(), Data: data})
}

// clientOf names the client in an audit event, which acted.
func clientOf(c *Client) map[string]any { return map[string]any{"type": c.Kind, "id": c.ID.String()} }

// touch records that the client's credential was used, at now, once the
// issuance has committed: at most once every touchEvery, and never waiting
// for a writer that holds the credential's row. A failure leaves the last
// use as it was.
func (t *Tokens) touch(ctx context.Context, c *Client, now time.Time) {
	if c.lastUsed != nil && now.Sub(*c.lastUsed) < touchEvery {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, touchTimeout)
	defer cancel()
	before := now.Add(-touchEvery)
	err := t.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		return agentiddb.New(tx).TouchCredential(ctx, agentiddb.TouchCredentialParams{UsedAt: &now, ID: c.credential, UsedBefore: &before})
	})
	if err != nil {
		t.logger.WarnContext(ctx, "token endpoint: recording a credential's last use failed", "error", err.Error())
	}
}

// AssertionsJob is the leader job that deletes, every minute, the used
// assertions that no replica can accept any more: those that expired more
// than the clocks' skew ago, in batches of cleanupBatch, each in a
// transaction of its own.
func (t *Tokens) AssertionsJob() jobs.Job {
	return jobs.Job{Name: "used-assertions-cleanup", Schedule: jobs.Every(cleanupEvery), Run: func(ctx context.Context) error {
		before := t.clk.Now().Add(-clockSkew)
		for {
			var deleted int64
			err := t.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
				var err error
				deleted, err = agentiddb.New(tx).DeleteExpiredAssertions(ctx, agentiddb.DeleteExpiredAssertionsParams{
					ExpiredBefore: before, BatchSize: cleanupBatch,
				})
				return err
			})
			if err != nil {
				return fmt.Errorf("deleting the expired assertions: %w", err)
			}
			if deleted < cleanupBatch {
				return nil
			}
		}
	}}
}
