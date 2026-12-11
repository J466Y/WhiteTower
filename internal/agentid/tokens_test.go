package agentid_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

const (
	// tokenIssuer is the issuer of the tests, and trustDomain the trust
	// domain of their subjects.
	tokenIssuer = "https://core.example.com"
	trustDomain = "example.com"
	// otherResource is a resource that only the tests serve, besides the
	// module API (the review's decision on question 3).
	otherResource = "https://tools.example.com/mcp"
)

// tokensFixture is the token endpoint on the credentials' fixture: a
// replica's key set with an active key, the issuance of tokens, which also
// serves otherResource, and the module API's verifier.
type tokensFixture struct {
	*fixture
	keyDir    *keysFixture
	keys      replica
	issuance  *agentid.Tokens
	verifier  *agentid.Verifier
	moduleAPI string
	logs      *bytes.Buffer // what the issuance logged
}

func setupTokens(t *testing.T) *tokensFixture {
	t.Helper()
	f := setup(t)
	k := &keysFixture{database: f.database, pool: f.pool, clk: f.clk, writer: f.opts.Writer, bus: notify.NewMemory(), dir: t.TempDir()}
	k.tokens = k.tokenKeys(f.clk)
	k.addKeyFile(t, "active.pem")
	k.rotate(t)
	r := k.keySet(k.dir)
	r.Refresh(context.Background())
	tf := &tokensFixture{
		fixture: f, keyDir: k, keys: r, moduleAPI: agentid.ModuleAPI(tokenIssuer), logs: &bytes.Buffer{},
		verifier: agentid.NewVerifier(agentid.VerifierOptions{Keys: r.KeySet, Clock: f.clk, Issuer: tokenIssuer, TrustDomain: trustDomain}),
	}
	tf.issuance = tf.tokensOn(t, f.pool)
	return tf
}

// tokensOn returns the issuance of tokens on pool.
func (f *tokensFixture) tokensOn(t *testing.T, pool *db.DB) *agentid.Tokens {
	t.Helper()
	tokens, err := agentid.NewTokens(agentid.TokensOptions{
		DB: pool, Clock: f.clk, Writer: f.opts.Writer, Keys: f.keys.KeySet, Issuer: tokenIssuer, TrustDomain: trustDomain,
		Lifetime: 5 * time.Minute, Resources: []string{otherResource}, Logger: slog.New(slog.NewTextHandler(f.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

// client is an agent or a module with a credential whose private half the
// test keeps, to sign its assertions.
type client struct {
	id         uuid.UUID
	key        any // an *ecdsa.PrivateKey, or an ed25519.PrivateKey
	alg        string
	thumbprint string
}

// clientKey makes a key pair of the algorithm given, and its public half as
// a JWK.
func clientKey(t *testing.T, alg string) (any, map[string]any) {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	if alg == "EdDSA" {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return private, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": enc(public)}
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return private, map[string]any{"kty": "EC", "crv": "P-256", "x": enc(point[1:33]), "y": enc(point[33:])}
}

// agentClient registers a new credential of the algorithm and the
// environment given for the agent, as Olivia.
func (f *tokensFixture) agentClient(t *testing.T, agent uuid.UUID, alg, environment string) client {
	t.Helper()
	private, jwk := clientKey(t, alg)
	c, err := f.creds.Register(context.Background(), f.olivia, agent, agentid.KeyInput{JWK: jwk}, environment, nil)
	if err != nil {
		t.Fatal(err)
	}
	return client{id: agent, key: private, alg: alg, thumbprint: c.Thumbprint}
}

// moduleClient registers a new ES256 credential for the module, as Omar.
func (f *tokensFixture) moduleClient(t *testing.T, module uuid.UUID, environment string) client {
	t.Helper()
	private, jwk := clientKey(t, "ES256")
	c, err := f.creds.RegisterForModule(context.Background(), f.omar, module, agentid.KeyInput{JWK: jwk}, environment, nil)
	if err != nil {
		t.Fatal(err)
	}
	return client{id: module, key: private, alg: "ES256", thumbprint: c.Thumbprint}
}

// pendingModuleClient adds a pending module with an ES256 credential of the
// production environment, written as no writer of the core would, since
// only an approved module takes a credential: the gate refuses it all the
// same.
func (f *tokensFixture) pendingModuleClient(t *testing.T, slug string) client {
	t.Helper()
	module := f.addModule(t, slug, "pending")
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := keys.PublicJWK(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := keys.Thumbprint(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO whitetower.machine_credentials (id, module_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
		VALUES ($1, $2, $3, $4, 'ES256', $3, 'production', $5)`, uuid.Must(uuid.NewV7()), module, kid, jwk, uuid.MustParse(f.omar.ID))
	return client{id: module, key: private, alg: "ES256", thumbprint: kid}
}

// assertion signs the client's assertion for the core: issued now, valid for
// two minutes, with a jti of its own, and with the changes given, as pairs
// of a claim's name and its value, of which nil removes the claim.
func (f *tokensFixture) assertion(t *testing.T, c client, changes ...any) string {
	t.Helper()
	now := f.clk.Now().Unix()
	claims := map[string]any{"iss": c.id.String(), "sub": c.id.String(), "aud": tokenIssuer, "jti": uuid.NewString(), "iat": now, "exp": now + 120}
	for i := 0; i < len(changes); i += 2 {
		name, _ := changes[i].(string)
		if changes[i+1] == nil {
			delete(claims, name)
			continue
		}
		claims[name] = changes[i+1]
	}
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return agentid.SignCompact(t, c.key, `{"alg":"`+c.alg+`","kid":"`+c.thumbprint+`","typ":"JWT"}`, string(body))
}

// request asks for a token for the resource, with the assertion given, in
// the steps of the token endpoint.
func (f *tokensFixture) request(tokens *agentid.Tokens, assertion, resource string) (*agentid.Token, error) {
	ctx := context.Background()
	a, err := agentid.ParseAssertion(assertion)
	if err != nil {
		return nil, err
	}
	c, err := tokens.Authenticate(ctx, a)
	if err != nil {
		return nil, err
	}
	return tokens.Issue(ctx, c, resource)
}

// issue asks for a token, which must be issued.
func (f *tokensFixture) issue(t *testing.T, c client, resource string) *agentid.Token {
	t.Helper()
	token, err := f.request(f.issuance, f.assertion(t, c), resource)
	if err != nil {
		t.Fatalf("a token for %s: %v", resource, err)
	}
	return token
}

// tokenEvent is an event of the token endpoint, with the columns that the
// audit log derives from it.
type tokenEvent struct {
	subject            *uuid.UUID
	envelopeSubject    string
	actorType, actorID string
	outcome            string
	reason             *string
	Client             map[string]string `json:"client"`
	Thumbprint         string            `json:"thumbprint"`
	Resource           string            `json:"resource"`
	Reason             string            `json:"reason"`
	AssertionID        string            `json:"assertion_id"`
	Environment        string            `json:"environment"`
	TokenID            string            `json:"token_id"`
	ExpiresAt          string            `json:"expires_at"`
	StateVersion       int64             `json:"state_version"`
}

// tokenEvents returns the events of a type, oldest first.
func (f *tokensFixture) tokenEvents(t *testing.T, typ string) []tokenEvent {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT subject_agent_id, actor_type, coalesce(actor_id, ''), coalesce(outcome, ''),
		  reason, canonical
		FROM whitetower.audit_events WHERE type = $1 ORDER BY id`, typ)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []tokenEvent
	for rows.Next() {
		var e tokenEvent
		var canonical []byte
		if err := rows.Scan(&e.subject, &e.actorType, &e.actorID, &e.outcome, &e.reason, &canonical); err != nil {
			t.Fatal(err)
		}
		var env struct {
			Subject string          `json:"subject"`
			Data    json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(canonical, &env); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(env.Data, &e); err != nil {
			t.Fatal(err)
		}
		e.envelopeSubject = env.Subject
		found = append(found, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

// lastRefusal returns the reason of the last refusal recorded, empty when
// none is.
func (f *tokensFixture) lastRefusal(t *testing.T) string {
	t.Helper()
	refused := f.tokenEvents(t, "whitetower.access_token.refused.v1")
	if len(refused) == 0 {
		return ""
	}
	return refused[len(refused)-1].Reason
}

// head returns the governance head's committed version.
func (f *tokensFixture) head(t *testing.T) int64 {
	t.Helper()
	var version int64
	if err := f.pool.QueryRow(context.Background(), `SELECT version FROM whitetower.governance_head`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	return version
}

// verified verifies the token's signature with the key of the replica's
// JWKS that its kid names, as any verifier of RFC 9068 would, and returns
// its claims.
func (f *tokensFixture) verified(t *testing.T, token string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	protected := jws.Signatures[0].Protected
	if typ := protected.ExtraHeaders["typ"]; typ != "at+jwt" || len(protected.ExtraHeaders) != 1 {
		t.Errorf("the token's header %+v", protected)
	}
	doc, err := f.keys.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(doc.Body, &set); err != nil {
		t.Fatal(err)
	}
	found := set.Key(protected.KeyID)
	if len(found) != 1 {
		t.Fatalf("the JWKS has %d keys of the token's kid %q", len(found), protected.KeyID)
	}
	payload, err := jws.Verify(found[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// The plan's step 6, AID-04: an agent in service and an approved module get
// tokens for the module API, signed with the replica's active key, whose
// claims name them, and each issuance is recorded, with the agent as its
// subject.
func TestAgentsAndModulesGetTokensForTheModuleAPI(t *testing.T) {
	f := setupTokens(t)
	f.clk.Advance(time.Minute)
	f.keys.Refresh(context.Background())
	now := f.clk.Now().Unix()
	agent := f.agentClient(t, f.agent, "ES256", "production")
	assertion := f.assertion(t, agent)
	token, err := f.request(f.issuance, assertion, f.moduleAPI)
	if err != nil {
		t.Fatal(err)
	}
	if token.ExpiresIn != 300 {
		t.Errorf("expires in %d seconds, want 300", token.ExpiresIn)
	}
	claims := f.verified(t, token.AccessToken)
	jti, _ := claims["jti"].(string)
	if _, err := uuid.Parse(jti); err != nil {
		t.Errorf("the jti %q is not a UUID", jti)
	}
	want := map[string]any{
		"iss": tokenIssuer, "sub": "spiffe://example.com/agent/" + f.agent.String(), "aud": f.moduleAPI,
		"client_id": f.agent.String(), "exp": json.Number(itoa(now + 300)), "iat": json.Number(itoa(now)), "jti": jti,
		"wt_agent_id": f.agent.String(), "wt_env": "production", "wt_risk_tier": "low", "wt_owner": f.olivia.ID,
		"wt_state_version": json.Number(itoa(f.head(t))), "wt_credential": agent.thumbprint,
	}
	if !maps.Equal(claims, want) {
		t.Errorf("claims %v\nwant %v", claims, want)
	}
	got, err := f.verifier.Verify(token.AccessToken)
	if err != nil || got.Kind != "agent" || got.ClientID != f.agent || got.Environment != "production" || got.ID != jti ||
		got.StateVersion != f.head(t) || got.ExpiresAt.Unix() != now+300 {
		t.Errorf("the module API's view %+v, %v", got, err)
	}
	issued := f.tokenEvents(t, "whitetower.access_token.issued.v1")
	if len(issued) != 1 {
		t.Fatalf("%d issued events", len(issued))
	}
	e := issued[0]
	if e.subject == nil || *e.subject != f.agent || e.actorType != "agent" || e.actorID != f.agent.String() || e.outcome != "success" ||
		e.Client["type"] != "agent" || e.Client["id"] != f.agent.String() || e.Thumbprint != agent.thumbprint || e.Resource != f.moduleAPI ||
		e.Environment != "production" || e.TokenID != jti || e.ExpiresAt != time.Unix(now+300, 0).UTC().Format("2006-01-02T15:04:05.000Z") ||
		e.StateVersion != f.head(t) {
		t.Errorf("issued event %+v", e)
	}
	var expires time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT expires_at FROM whitetower.used_assertions WHERE client_id = $1`,
		f.agent.String()).Scan(&expires); err != nil || expires.Unix() != now+120 {
		t.Errorf("the used assertion expires at %v, %v; want the assertion's expiry", expires, err)
	}

	// An EdDSA credential of the non-production environment.
	ed := f.agentClient(t, f.agent, "EdDSA", "non_production")
	if claims := f.verified(t, f.issue(t, ed, f.moduleAPI).AccessToken); claims["wt_env"] != "non_production" || claims["wt_credential"] != ed.thumbprint {
		t.Errorf("the EdDSA credential's token %v", claims)
	}

	// A module's token names the module, and nothing of an agent.
	module := f.moduleClient(t, f.addModule(t, "k8s-guard", "approved"), "production")
	claims = f.verified(t, f.issue(t, module, f.moduleAPI).AccessToken)
	if claims["sub"] != "spiffe://example.com/module/"+module.id.String() || claims["client_id"] != module.id.String() ||
		claims["wt_env"] != "production" || claims["wt_credential"] != module.thumbprint {
		t.Errorf("module's claims %v", claims)
	}
	for _, name := range []string{"wt_agent_id", "wt_risk_tier", "wt_owner"} {
		if _, ok := claims[name]; ok {
			t.Errorf("a module's token carries %s", name)
		}
	}
	issued = f.tokenEvents(t, "whitetower.access_token.issued.v1")
	if e := issued[len(issued)-1]; e.subject != nil || e.envelopeSubject != "" || e.actorType != "module" ||
		e.actorID != module.id.String() || e.Client["type"] != "module" {
		t.Errorf("a module's issued event %+v", e)
	}
}

// Security test ST-27: tokens are issued only for the resources configured,
// the module API and, in the tests, otherResource; the module API refuses a
// token for any other audience.
func TestTokensAreIssuedOnlyForTheResourcesConfigured(t *testing.T) {
	f := setupTokens(t)
	for resource, served := range map[string]bool{
		f.moduleAPI: true, otherResource: true,
		f.moduleAPI + "/": false, f.moduleAPI + "/v1alpha1": false, tokenIssuer: false, tokenIssuer + "/oauth2/token": false,
		"https://CORE.example.com/module-api": false, "": false,
	} {
		if got := f.issuance.Serves(resource); got != served {
			t.Errorf("serves %q: %v, want %v", resource, got, served)
		}
	}
	mvp, err := agentid.NewTokens(agentid.TokensOptions{
		DB: f.pool, Clock: f.clk, Writer: f.opts.Writer, Keys: f.keys.KeySet, Issuer: tokenIssuer, TrustDomain: trustDomain,
		Lifetime: time.Minute, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil || mvp.Serves(otherResource) || !mvp.Serves(f.moduleAPI) {
		t.Errorf("the MVP's issuance serves another resource: %v", err)
	}
	for _, lifetime := range []time.Duration{0, -time.Minute, 15*time.Minute + time.Second} {
		if _, err := agentid.NewTokens(agentid.TokensOptions{Lifetime: lifetime}); err == nil {
			t.Errorf("a lifetime of %s was accepted", lifetime)
		}
	}

	agent := f.agentClient(t, f.agent, "ES256", "production")
	token := f.issue(t, agent, otherResource)
	if claims := f.verified(t, token.AccessToken); claims["aud"] != otherResource {
		t.Errorf("the token's audience %v", claims["aud"])
	}
	if _, err := f.verifier.Verify(token.AccessToken); !errors.Is(err, agentid.ErrTokenRefused) {
		t.Errorf("the module API took a token for %s: %v", otherResource, err)
	}
}

// put sets the agent's lifecycle state, the state it was suspended from, and
// whether it is halted, as plans P1-04 and P1-08 would.
func (f *tokensFixture) put(t *testing.T, agent uuid.UUID, state, from string, halted bool) {
	t.Helper()
	var suspendedFrom, reason *string
	var suspendedAt, retiredAt *time.Time
	switch state {
	case "suspended":
		suspendedFrom, reason, suspendedAt = &from, new("manual"), &epoch
	case "retired":
		retiredAt = &epoch
	}
	f.exec(t, `UPDATE whitetower.agents SET lifecycle_state = $2, suspended_from = $3, suspension_reason = $4, suspended_at = $5,
		  retired_at = $6 WHERE id = $1`, agent, state, suspendedFrom, reason, suspendedAt, retiredAt)
	runState, halts := "running", "{}"
	if halted {
		runState, halts = "halted", "{"+uuid.NewString()+"}"
	}
	f.exec(t, `UPDATE whitetower.governance_state SET lifecycle_state = $2, run_state = $3, agent_halt_ids = $4::uuid[],
		  state_version = whitetower.next_governance_version() WHERE agent_id = $1`, agent, state, runState, halts)
}

// haltFleet halts the whole fleet, or releases it, as plan P1-08 would.
func (f *tokensFixture) haltFleet(t *testing.T, halted bool) {
	t.Helper()
	runState, halts := "running", "{}"
	if halted {
		runState, halts = "halted", "{"+uuid.NewString()+"}"
	}
	f.exec(t, `UPDATE whitetower.fleet_state SET run_state = $1, halt_ids = $2::uuid[], state_version = whitetower.next_governance_version()`,
		runState, halts)
}

// Security test ST-28: halted, suspended and retired agents get no token for
// any audience but the module API; halted and suspended agents still get
// module API tokens, as the state they were suspended from allows, so that
// their enforcement points acknowledge the halt and deliver their evidence
// (DC-1); retired agents get none. Validated and ready agents get tokens
// from non-production credentials only, and modules for the module API
// only, while they are approved.
func TestTheGateDecidesWhoGetsATokenForWhichResource(t *testing.T) {
	f := setupTokens(t)
	production := f.agentClient(t, f.agent, "ES256", "production")
	nonProduction := f.agentClient(t, f.agent, "EdDSA", "non_production")
	for _, tt := range []struct {
		state, from        string
		halted, fleet      bool
		client             client
		moduleAPI, another string // the reason of the refusal, none when issued
	}{
		{state: "active", client: production},
		{state: "active", client: nonProduction},
		{state: "validated", client: nonProduction},
		{state: "validated", client: production, moduleAPI: "environment", another: "environment"},
		{state: "ready", client: nonProduction},
		{state: "ready", client: production, moduleAPI: "environment", another: "environment"},
		{state: "suspended", from: "active", client: production, another: "suspended"},
		{state: "suspended", from: "validated", client: nonProduction, another: "suspended"},
		{state: "suspended", from: "ready", client: production, moduleAPI: "environment", another: "environment"},
		{state: "active", halted: true, client: production, another: "halted"},
		{state: "suspended", from: "active", halted: true, client: production, another: "suspended"},
		{state: "active", fleet: true, client: production, another: "fleet_halted"},
		{state: "suspended", from: "active", fleet: true, client: production, another: "suspended"},
		{state: "draft", client: nonProduction, moduleAPI: "lifecycle", another: "lifecycle"},
		{state: "proposed", client: nonProduction, moduleAPI: "lifecycle", another: "lifecycle"},
		{state: "rejected", client: nonProduction, moduleAPI: "lifecycle", another: "lifecycle"},
		{state: "retired", client: production, moduleAPI: "lifecycle", another: "lifecycle"},
		{state: "retired", halted: true, client: production, moduleAPI: "lifecycle", another: "lifecycle"},
	} {
		f.put(t, f.agent, tt.state, tt.from, tt.halted)
		f.haltFleet(t, tt.fleet)
		for resource, want := range map[string]string{f.moduleAPI: tt.moduleAPI, otherResource: tt.another} {
			name := tt.state + " from " + tt.from + ", " + tt.client.alg + ", for " + resource
			if tt.halted {
				name += ", halted"
			}
			if tt.fleet {
				name += ", the fleet halted"
			}
			token, err := f.request(f.issuance, f.assertion(t, tt.client), resource)
			switch {
			case want == "" && err != nil:
				t.Errorf("%s: %v, want a token", name, err)
			case want == "":
				if claims := f.verified(t, token.AccessToken); claims["aud"] != resource {
					t.Errorf("%s: the token's audience %v", name, claims["aud"])
				}
			case !errors.Is(err, agentid.ErrUnauthorizedClient):
				t.Errorf("%s: %v, want an unauthorized client", name, err)
			case f.lastRefusal(t) != want:
				t.Errorf("%s: refused for %q, want %q", name, f.lastRefusal(t), want)
			}
		}
	}

	// A module gets tokens for the module API only, while it is approved.
	f.haltFleet(t, false)
	id := f.addModule(t, "k8s-guard", "approved")
	module := f.moduleClient(t, id, "production")
	f.issue(t, module, f.moduleAPI)
	if _, err := f.request(f.issuance, f.assertion(t, module), otherResource); !errors.Is(err, agentid.ErrUnauthorizedClient) ||
		f.lastRefusal(t) != "resource" {
		t.Errorf("a module's token for another resource: %v, %q", err, f.lastRefusal(t))
	}
	pending := f.pendingModuleClient(t, "k8s-pending")
	if _, err := f.request(f.issuance, f.assertion(t, pending), f.moduleAPI); !errors.Is(err, agentid.ErrUnauthorizedClient) ||
		f.lastRefusal(t) != "module_not_approved" {
		t.Errorf("a pending module: %v, %q", err, f.lastRefusal(t))
	}
	// The module's status alone refuses it, before its credentials are
	// revoked with it.
	f.exec(t, `UPDATE whitetower.modules SET status = 'revoked', revoked_by = $2, revoked_at = $3 WHERE id = $1`,
		id, uuid.MustParse(f.omar.ID), epoch)
	if _, err := f.request(f.issuance, f.assertion(t, module), f.moduleAPI); !errors.Is(err, agentid.ErrUnauthorizedClient) ||
		f.lastRefusal(t) != "module_not_approved" {
		t.Errorf("a revoked module: %v, %q", err, f.lastRefusal(t))
	}
	for _, e := range f.tokenEvents(t, "whitetower.access_token.refused.v1") {
		if e.outcome != "failure" || e.reason == nil || *e.reason != e.Reason || e.AssertionID == "" {
			t.Errorf("refused event %+v", e)
		}
	}
}

// Security test ST-25: a revoked credential gets no token, nor one that has
// expired; a token never outlives its credential.
func TestARevokedOrExpiredCredentialGetsNoToken(t *testing.T) {
	f := setupTokens(t)
	ctx := context.Background()
	revoked := f.agentClient(t, f.agent, "ES256", "production")
	if _, err := f.creds.Revoke(ctx, f.omar, f.agent, revoked.thumbprint); err != nil {
		t.Fatal(err)
	}
	if _, err := f.request(f.issuance, f.assertion(t, revoked), f.moduleAPI); !errors.Is(err, agentid.ErrUnauthorizedClient) ||
		f.lastRefusal(t) != "credential_revoked" {
		t.Errorf("a revoked credential: %v, %q", err, f.lastRefusal(t))
	}

	private, jwk := clientKey(t, "ES256")
	expires := epoch.Add(3 * time.Minute)
	c, err := f.creds.Register(ctx, f.olivia, f.agent, agentid.KeyInput{JWK: jwk}, "production", &expires)
	if err != nil {
		t.Fatal(err)
	}
	expiring := client{id: f.agent, key: private, alg: "ES256", thumbprint: c.Thumbprint}
	token := f.issue(t, expiring, f.moduleAPI)
	if claims := f.verified(t, token.AccessToken); token.ExpiresIn != 180 || claims["exp"] != json.Number(itoa(expires.Unix())) {
		t.Errorf("a token of a credential that expires in 3 minutes: expires in %d, exp %v", token.ExpiresIn, claims["exp"])
	}
	// In its last second, it gets a token of one second; then none.
	f.clk.Advance(3*time.Minute - time.Millisecond)
	f.keys.Refresh(ctx)
	if token := f.issue(t, expiring, f.moduleAPI); token.ExpiresIn != 1 {
		t.Errorf("a token of the credential's last second expires in %d seconds", token.ExpiresIn)
	}
	f.clk.Advance(time.Millisecond)
	if _, err := f.request(f.issuance, f.assertion(t, expiring), f.moduleAPI); !errors.Is(err, agentid.ErrUnauthorizedClient) ||
		f.lastRefusal(t) != "credential_expired" {
		t.Errorf("an expired credential: %v, %q", err, f.lastRefusal(t))
	}
}

// Security test ST-25: an assertion is used once. Presented again, by
// anyone, it is refused, and recorded once, when it is first replayed; the
// same jti from another client is another assertion.
func TestAReplayedAssertionIsRefusedAndRecordedOnce(t *testing.T) {
	f := setupTokens(t)
	agent := f.agentClient(t, f.agent, "ES256", "production")
	jti := "invoice-triage/" + uuid.NewString()
	assertion := f.assertion(t, agent, "jti", jti)
	if _, err := f.request(f.issuance, assertion, f.moduleAPI); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(10 * time.Second)
	firstReplay := f.clk.Now()
	for range 2 {
		if _, err := f.request(f.issuance, assertion, otherResource); !errors.Is(err, agentid.ErrInvalidClient) {
			t.Errorf("a replay: %v, want an invalid client", err)
		}
		f.clk.Advance(10 * time.Second)
	}
	var replayedAt *time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT replayed_at FROM whitetower.used_assertions WHERE client_id = $1 AND jti = $2`,
		f.agent.String(), jti).Scan(&replayedAt); err != nil {
		t.Fatal(err)
	}
	if replayedAt == nil || !replayedAt.Equal(firstReplay) {
		t.Errorf("replayed at %v, want %v", replayedAt, firstReplay)
	}
	refused := f.tokenEvents(t, "whitetower.access_token.refused.v1")
	if len(refused) != 1 || refused[0].Reason != "assertion_replayed" || refused[0].AssertionID != jti ||
		refused[0].Resource != otherResource || refused[0].Thumbprint != agent.thumbprint || *refused[0].subject != f.agent {
		t.Fatalf("refused events %+v", refused)
	}
	if n := len(f.tokenEvents(t, "whitetower.access_token.issued.v1")); n != 1 {
		t.Errorf("%d tokens issued", n)
	}

	// Another agent may use the same jti.
	f.keys.Refresh(context.Background())
	other := f.agentClient(t, f.addAgent(t, "support-bot", "active"), "ES256", "production")
	if _, err := f.request(f.issuance, f.assertion(t, other, "jti", jti), f.moduleAPI); err != nil {
		t.Errorf("another client's assertion with the same jti: %v", err)
	}
}

// The review's decision on the replay cache: the gate's refusal uses the
// assertion up, so that a client cannot present it again once the gate
// would allow it.
func TestAnAssertionIsUsedUpWhateverTheGateDecides(t *testing.T) {
	f := setupTokens(t)
	module := f.pendingModuleClient(t, "k8s-guard")
	assertion := f.assertion(t, module)
	if _, err := f.request(f.issuance, assertion, f.moduleAPI); !errors.Is(err, agentid.ErrUnauthorizedClient) {
		t.Fatalf("a pending module: %v", err)
	}
	f.exec(t, `UPDATE whitetower.modules SET status = 'approved', approved_by = $2, approved_at = $3 WHERE id = $1`,
		module.id, uuid.MustParse(f.omar.ID), epoch)
	if _, err := f.request(f.issuance, assertion, f.moduleAPI); !errors.Is(err, agentid.ErrInvalidClient) || f.lastRefusal(t) != "assertion_replayed" {
		t.Errorf("the assertion presented again: %v, %q", err, f.lastRefusal(t))
	}
	f.issue(t, module, f.moduleAPI)
}

// Security test ST-25: an assertion whose signature verifies, and whose
// claims are refused, gets no token: it is expired, for another audience,
// issued ahead of the clock beyond the skew, or valid for too long. Each
// refusal is recorded with its reason, and uses up no jti.
func TestARefusedClaimIsRecordedWithItsReason(t *testing.T) {
	f := setupTokens(t)
	agent := f.agentClient(t, f.agent, "ES256", "production")
	now := f.clk.Now().Unix()
	for _, tt := range []struct {
		name    string
		changes []any
		reason  string
	}{
		{"expired", []any{"iat", now - 180, "exp", now - 60}, "expired"},
		{"for another audience", []any{"aud", "https://other.example.com"}, "audience"},
		{"for the token endpoint", []any{"aud", tokenIssuer + "/oauth2/token"}, "audience"},
		{"for several audiences", []any{"aud", []string{tokenIssuer}}, "audience"},
		{"issued ahead of the clock", []any{"iat", now + 120, "exp", now + 240}, "clock_skew"},
		{"not valid before a later time", []any{"nbf", now + 120}, "clock_skew"},
		{"valid for too long", []any{"exp", now + 600}, "lifetime"},
		{"without a jti", []any{"jti", nil}, "claims"},
		{"without an exp", []any{"exp", nil}, "claims"},
		{"acting for another", []any{"act", map[string]string{"sub": "someone"}}, "claims"},
	} {
		if _, err := f.request(f.issuance, f.assertion(t, agent, tt.changes...), f.moduleAPI); !errors.Is(err, agentid.ErrInvalidClient) {
			t.Errorf("%s: %v, want an invalid client", tt.name, err)
			continue
		}
		refused := f.tokenEvents(t, "whitetower.access_token.refused.v1")
		last := refused[len(refused)-1]
		if last.Reason != tt.reason || (last.AssertionID == "") != (tt.name == "without a jti") || *last.subject != f.agent {
			t.Errorf("%s: recorded %+v, want the reason %q", tt.name, last, tt.reason)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.used_assertions`); n != 0 {
		t.Errorf("%d assertions used up", n)
	}
	if n := len(f.tokenEvents(t, "whitetower.access_token.issued.v1")); n != 0 {
		t.Errorf("%d tokens issued", n)
	}
}

// Security test ST-26: algorithm confusion is refused for assertions: none,
// HMAC keyed with the credential's public key, and an algorithm that does
// not match the registered key. Security test ST-25: so is an assertion
// signed with an unknown key, another client's, or a key other than the one
// its kid names, and one whose iss differs from its sub. None is recorded,
// nor uses up a jti: the client is not authenticated.
func TestAnAssertionIsSignedWithTheClientsRegisteredKey(t *testing.T) {
	f := setupTokens(t)
	es := f.agentClient(t, f.agent, "ES256", "production")
	ed := f.agentClient(t, f.agent, "EdDSA", "production")
	other := f.agentClient(t, f.addAgent(t, "support-bot", "active"), "ES256", "production")
	var stored []byte
	if err := f.pool.QueryRow(context.Background(), `SELECT public_jwk FROM whitetower.machine_credentials WHERE thumbprint = $1`,
		es.thumbprint).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	edKey, _ := clientKey(t, "EdDSA")
	esKey, esJWK := clientKey(t, "ES256")
	claims := func(c client) string {
		now := f.clk.Now().Unix()
		body, err := json.Marshal(map[string]any{"iss": c.id, "sub": c.id, "aud": tokenIssuer, "jti": uuid.NewString(), "iat": now, "exp": now + 60})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	signed := func(key any, alg, kid, claims string) string {
		return agentid.SignCompact(t, key, `{"alg":"`+alg+`","kid":"`+kid+`"}`, claims)
	}
	const (
		badAlg      = "the assertion's alg is not ES256 or EdDSA"
		otherAlg    = "the assertion's alg is not its credential's"
		noKey       = "no credential of the client has the assertion's kid"
		badSig      = "the assertion's signature does not verify"
		otherClient = "the assertion's iss and sub are not the same string"
	)
	for name, tt := range map[string]struct{ assertion, refusal string }{
		"none":                      {signed(nil, "none", es.thumbprint, claims(es)), badAlg},
		"HS256 keyed with the JWK":  {signed(stored, "HS256", es.thumbprint, claims(es)), badAlg},
		"EdDSA for an ES256 key":    {signed(edKey, "EdDSA", es.thumbprint, claims(es)), otherAlg},
		"ES256 for an EdDSA key":    {signed(esKey, "ES256", ed.thumbprint, claims(ed)), otherAlg},
		"an unknown key":            {signed(esKey, "ES256", thumbprintOf(t, key{jwk: esJWK}), claims(es)), noKey},
		"another client's key":      {signed(other.key, "ES256", other.thumbprint, claims(es)), noKey},
		"another client's ID":       {signed(es.key, "ES256", es.thumbprint, claims(other)), noKey},
		"the ID of no client":       {signed(es.key, "ES256", es.thumbprint, claims(client{id: uuid.New()})), noKey},
		"another key under its kid": {signed(esKey, "ES256", es.thumbprint, claims(es)), badSig},
		"iss and sub that differ": {signed(es.key, "ES256", es.thumbprint,
			`{"iss":"`+es.id.String()+`","sub":"`+other.id.String()+`","aud":"`+tokenIssuer+`","jti":"a","iat":1,"exp":2}`), otherClient},
	} {
		if _, err := f.request(f.issuance, tt.assertion, f.moduleAPI); !errors.Is(err, agentid.ErrInvalidClient) ||
			!strings.HasSuffix(err.Error(), tt.refusal) {
			t.Errorf("%s: %v, want an invalid client: %s", name, err, tt.refusal)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.audit_events WHERE type LIKE 'whitetower.access_token.%'`); n != 0 {
		t.Errorf("%d events recorded", n)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.used_assertions`); n != 0 {
		t.Errorf("%d assertions used up", n)
	}
	// Each key signs for its own credential.
	f.issue(t, es, f.moduleAPI)
	f.issue(t, ed, f.moduleAPI)
}

// The design of the halt path, decision 5, and the review's decision on
// the gate: the gate is one plain read, which waits for no lock that a halt
// holds, and sees every halt committed before it. The agent's next request
// after its halt commits is refused for anything but the module API, within
// the same second, and its module API token carries the halt's version.
func TestTheGateSeesEveryCommittedHaltAndWaitsForNone(t *testing.T) {
	f := setupTokens(t)
	agent := f.agentClient(t, f.agent, "ES256", "production")
	module := f.moduleClient(t, f.addModule(t, "k8s-guard", "approved"), "production")
	impatient := f.tokensOn(t, f.impatientPool(t))
	before := f.head(t)
	release := f.holding(t,
		`SELECT 1 FROM whitetower.agents FOR NO KEY UPDATE`,
		`SELECT 1 FROM whitetower.modules FOR UPDATE`,
		`SELECT 1 FROM whitetower.machine_credentials FOR UPDATE`,
		advisoryLock(f.agent), advisoryLock(module.id),
		`UPDATE whitetower.fleet_state SET run_state = 'halted', halt_ids = ARRAY[gen_random_uuid()],
		  state_version = whitetower.next_governance_version()`,
		`UPDATE whitetower.governance_state SET run_state = 'halted', agent_halt_ids = ARRAY[gen_random_uuid()],
		  state_version = whitetower.next_governance_version()`,
	)
	for name, tt := range map[string]struct {
		c        client
		resource string
	}{
		"the agent, for the module API":     {agent, f.moduleAPI},
		"the agent, for another resource":   {agent, otherResource},
		"the module, for the module API":    {module, f.moduleAPI},
		"the agent, a second time, another": {agent, otherResource},
	} {
		token, err := f.request(impatient, f.assertion(t, tt.c), tt.resource)
		if err != nil {
			t.Fatalf("%s, while a halt holds its locks: %v", name, err)
		}
		if claims := f.verified(t, token.AccessToken); claims["wt_state_version"] != json.Number(itoa(before)) {
			t.Errorf("%s: the state version %v, want the committed one, %d", name, claims["wt_state_version"], before)
		}
	}
	release()

	// The halt commits: within the same second, the agent's next request is
	// refused, but for the module API.
	f.put(t, f.agent, "active", "", true)
	halted := f.head(t)
	if _, err := f.request(impatient, f.assertion(t, agent), otherResource); !errors.Is(err, agentid.ErrUnauthorizedClient) ||
		f.lastRefusal(t) != "halted" {
		t.Errorf("the halted agent's next request: %v, %q", err, f.lastRefusal(t))
	}
	token, err := f.request(impatient, f.assertion(t, agent), f.moduleAPI)
	if err != nil {
		t.Fatal(err)
	}
	if claims := f.verified(t, token.AccessToken); claims["wt_state_version"] != json.Number(itoa(halted)) {
		t.Errorf("the module API token's state version %v, want the halt's, %d", claims["wt_state_version"], halted)
	}
}

// lastUsed returns when the credential was last used.
func (f *tokensFixture) lastUsed(t *testing.T, thumbprint string) *time.Time {
	t.Helper()
	var at *time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT last_used_at FROM whitetower.machine_credentials WHERE thumbprint = $1`,
		thumbprint).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// The review's decision on the last use: the endpoint records a
// credential's last use, at the time of the application's clock, at most
// once an hour, after the issuance commits, and never waits for a writer
// that holds the credential's row.
func TestTheLastUseIsRecordedHourlyWithoutWaiting(t *testing.T) {
	f := setupTokens(t)
	ctx := context.Background()
	agent := f.agentClient(t, f.agent, "ES256", "production")
	issued := func() {
		t.Helper()
		f.keys.Refresh(ctx)
		f.issue(t, agent, f.moduleAPI)
	}
	issued()
	equalTime(t, "the first use", f.lastUsed(t, agent.thumbprint), epoch)
	f.clk.Advance(59 * time.Minute)
	issued()
	equalTime(t, "a use within the hour", f.lastUsed(t, agent.thumbprint), epoch)
	f.clk.Advance(time.Minute)
	issued()
	equalTime(t, "a use an hour later", f.lastUsed(t, agent.thumbprint), epoch.Add(time.Hour))

	f.clk.Advance(2 * time.Hour)
	f.keys.Refresh(ctx)
	release := f.holding(t, `SELECT 1 FROM whitetower.machine_credentials FOR UPDATE`)
	if _, err := f.request(f.tokensOn(t, f.impatientPool(t)), f.assertion(t, agent), f.moduleAPI); err != nil {
		t.Fatalf("an issuance while a writer holds the credential: %v", err)
	}
	release()
	equalTime(t, "a use while a writer holds the credential", f.lastUsed(t, agent.thumbprint), epoch.Add(time.Hour))

	// Two replicas that read the credential before either records its use
	// still record it once an hour: the second finds the first's.
	f.keys.Refresh(ctx)
	var read [2]*agentid.Client
	for i := range read {
		a, err := agentid.ParseAssertion(f.assertion(t, agent))
		if err != nil {
			t.Fatal(err)
		}
		if read[i], err = f.issuance.Authenticate(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.issuance.Issue(ctx, read[0], f.moduleAPI); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(30 * time.Second)
	f.keys.Refresh(ctx)
	if _, err := f.issuance.Issue(ctx, read[1], f.moduleAPI); err != nil {
		t.Fatal(err)
	}
	equalTime(t, "a use that another replica recorded within the hour", f.lastUsed(t, agent.thumbprint), epoch.Add(3*time.Hour))
	if f.logs.Len() > 0 {
		t.Errorf("the issuance logged %s", f.logs)
	}
}

// The review's decision on the replay cache: the leader deletes, in
// batches, the used assertions that no replica accepts any more, those that
// expired more than the clocks' skew ago, and keeps the others.
func TestTheCleanupDeletesTheAssertionsThatNoReplicaAccepts(t *testing.T) {
	f := setupTokens(t)
	f.exec(t, `INSERT INTO whitetower.used_assertions (client_id, jti, expires_at)
		SELECT gen_random_uuid()::text, 'jti-' || n, $1 FROM generate_series(1, 10001) n`, epoch.Add(-61*time.Second))
	kept := map[string]time.Time{"skew": epoch.Add(-time.Minute), "live": epoch.Add(time.Minute)}
	for jti, expires := range kept {
		f.exec(t, `INSERT INTO whitetower.used_assertions (client_id, jti, expires_at) VALUES ($1, $2, $3)`, uuid.NewString(), jti, expires)
	}
	job := f.issuance.AssertionsJob()
	if job.Name != "used-assertions-cleanup" {
		t.Errorf("the job %q", job.Name)
	}
	if err := job.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.used_assertions WHERE jti IN ('skew', 'live')`); n != 2 {
		t.Errorf("%d assertions kept, want 2", n)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.used_assertions`); n != 2 {
		t.Errorf("%d assertions left, want 2", n)
	}
}

// The review's decision on question 5: while the replica cannot sign, it
// issues nothing, and writes nothing: neither a jti nor an event.
func TestNoTokenIsIssuedWhileTheReplicaCannotSign(t *testing.T) {
	f := setupTokens(t)
	ctx := context.Background()
	agent := f.agentClient(t, f.agent, "ES256", "production")
	if err := f.issuance.Available(); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(agentid.StaleAfter + time.Second)
	if err := f.issuance.Available(); !errors.Is(err, agentid.ErrKeysUnavailable) {
		t.Errorf("stale keys: %v", err)
	}
	if _, err := f.request(f.issuance, f.assertion(t, agent), f.moduleAPI); !errors.Is(err, agentid.ErrKeysUnavailable) {
		t.Errorf("an issuance with stale keys: %v", err)
	}
	f.keyDir.removeKeyFile(t, "active.pem")
	f.keys.Refresh(ctx)
	if _, err := f.request(f.issuance, f.assertion(t, agent), f.moduleAPI); !errors.Is(err, agentid.ErrKeysUnavailable) {
		t.Errorf("an issuance without the active key's private half: %v", err)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.used_assertions`); n != 0 {
		t.Errorf("%d assertions used up", n)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.audit_events WHERE type LIKE 'whitetower.access_token.%'`); n != 0 {
		t.Errorf("%d events recorded", n)
	}
}

// The review's decision on question 4: a revoked credential's live tokens
// die on every replica once it reads the revocation, whose time comes from
// the application's clock, here a week behind PostgreSQL's.
func TestARevokedCredentialsLiveTokensAreRefused(t *testing.T) {
	f := setupTokens(t)
	ctx := context.Background()
	agent := f.agentClient(t, f.agent, "ES256", "production")
	kept := f.agentClient(t, f.agent, "ES256", "production")
	token, other := f.issue(t, agent, f.moduleAPI).AccessToken, f.issue(t, kept, f.moduleAPI).AccessToken
	f.clk.Advance(10 * time.Second)
	if _, err := f.creds.Revoke(ctx, f.omar, f.agent, agent.thumbprint); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier.Verify(token); err != nil {
		t.Fatalf("before the replica reads the revocation: %v", err)
	}
	f.keys.Refresh(ctx)
	if _, err := f.verifier.Verify(token); !errors.Is(err, agentid.ErrTokenRefused) {
		t.Errorf("a token of a revoked credential: %v", err)
	}
	if _, err := f.verifier.Verify(other); err != nil {
		t.Errorf("a token of another credential: %v", err)
	}

	// The replicas keep a revocation as long as a token of the longest
	// lifetime lives: here, to the last second of a 15-minute token.
	longest, err := agentid.NewTokens(agentid.TokensOptions{
		DB: f.pool, Clock: f.clk, Writer: f.opts.Writer, Keys: f.keys.KeySet, Issuer: tokenIssuer, TrustDomain: trustDomain,
		Lifetime: 15 * time.Minute, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	last := f.agentClient(t, f.agent, "ES256", "production")
	tokens := map[string]string{}
	for name, c := range map[string]client{"revoked": last, "kept": kept} {
		token, err := f.request(longest, f.assertion(t, c), f.moduleAPI)
		if err != nil {
			t.Fatal(err)
		}
		tokens[name] = token.AccessToken
	}
	if _, err := f.creds.Revoke(ctx, f.omar, f.agent, last.thumbprint); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(15*time.Minute - time.Second)
	f.keys.Refresh(ctx)
	if _, err := f.verifier.Verify(tokens["revoked"]); !errors.Is(err, agentid.ErrTokenRefused) {
		t.Errorf("a token of a credential revoked 15 minutes ago, in its last second: %v", err)
	}
	if _, err := f.verifier.Verify(tokens["kept"]); err != nil {
		t.Errorf("a token of another credential, in its last second: %v", err)
	}
}

// commitWatch is a bus that checks, at each announcement of a revocation,
// that the revocation has committed, by counting on a connection of its own
// the credentials revoked then. An announcement inside a transaction fails
// the test.
type commitWatch struct {
	*notify.Memory
	t       *testing.T
	pool    *db.DB
	revoked chan int
}

func (b *commitWatch) Publish(ctx context.Context, tx *db.Tx, channel, payload string) error {
	b.t.Errorf("%q announced on %s inside a transaction", payload, channel)
	return b.Memory.Publish(ctx, tx, channel, payload)
}

func (b *commitWatch) PublishCommitted(ctx context.Context, channel, payload string) error {
	if channel == agentid.CredentialsChannel {
		var n int
		if err := b.pool.QueryRow(ctx, `SELECT count(*) FROM whitetower.machine_credentials WHERE status = 'revoked'`).Scan(&n); err != nil {
			b.t.Error(err)
		}
		b.revoked <- n
	}
	return b.Memory.PublishCommitted(ctx, channel, payload)
}

// announced waits for a revocation to be announced, which must find the
// number of credentials revoked given.
func (b *commitWatch) announced(t *testing.T, want int) {
	t.Helper()
	select {
	case n := <-b.revoked:
		if n != want {
			t.Errorf("announced with %d credentials revoked, want %d", n, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no revocation was announced")
	}
}

// quiet fails the test if a revocation was announced: the announcements run
// before the transaction's InTx returns.
func (b *commitWatch) quiet(t *testing.T, what string) {
	t.Helper()
	select {
	case n := <-b.revoked:
		t.Errorf("%s announced a revocation, with %d revoked", what, n)
	default:
	}
}

// watchRevocations makes the credentials and the retirements of the fixture
// announce on a commitWatch, to which the replica's key set subscribes, runs
// the key set, and returns the bus and a function that waits for the
// replica's verifier to refuse a token.
func (f *tokensFixture) watchRevocations(t *testing.T) (bus *commitWatch, dies func(token string)) {
	t.Helper()
	bus = &commitWatch{Memory: notify.NewMemory(), t: t, pool: f.pool, revoked: make(chan int, 4)}
	f.opts.Bus = bus
	f.creds = agentid.New(f.opts)
	cancel, err := bus.Subscribe(agentid.CredentialsChannel, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	running, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.keys.Run(running); close(done) }()
	t.Cleanup(func() { stop(); <-done; cancel() })
	return bus, func(token string) {
		t.Helper()
		eventually(t, func() bool { _, err := f.verifier.Verify(token); return errors.Is(err, agentid.ErrTokenRefused) })
	}
}

// The review's decision on question 4: a revocation, a rotation and the
// retirement of an agent (T14) are announced to every replica once they
// commit, never inside their transactions, and each replica's key set reads
// them at once, so that the revoked credentials' live tokens die without
// waiting for its next read.
func TestARevocationIsAnnouncedOnceItCommits(t *testing.T) {
	f := setupTokens(t)
	ctx := context.Background()
	bus, dies := f.watchRevocations(t)

	revoked := f.agentClient(t, f.agent, "ES256", "production")
	token := f.issue(t, revoked, f.moduleAPI).AccessToken
	if _, err := f.creds.Revoke(ctx, f.omar, f.agent, revoked.thumbprint); err != nil {
		t.Fatal(err)
	}
	bus.announced(t, 1)
	dies(token)

	rotated := f.agentClient(t, f.agent, "ES256", "production")
	token = f.issue(t, rotated, f.moduleAPI).AccessToken
	_, jwk := clientKey(t, "ES256")
	if _, err := f.creds.Rotate(ctx, f.olivia, f.agent, rotated.thumbprint, agentid.KeyInput{JWK: jwk}, nil); err != nil {
		t.Fatal(err)
	}
	bus.announced(t, 2)
	dies(token)

	// The retirement revokes the rotation's new credential, and another.
	last := f.agentClient(t, f.agent, "ES256", "production")
	token = f.issue(t, last, f.moduleAPI).AccessToken
	if err := f.retire(ctx, f.lifecycle(), f.agent); err != nil {
		t.Fatal(err)
	}
	bus.announced(t, 4)
	dies(token)

	// A retirement that revokes nothing announces nothing.
	if err := f.retire(ctx, f.lifecycle(), f.addAgent(t, "support-bot", "active")); err != nil {
		t.Fatal(err)
	}
	bus.quiet(t, "a retirement without credentials")
}

// The review's decision on question 4, for the module credentials of plan
// P1-07.1: the revocation and the rotation of a module's credential, and the
// revocation of the module, which revokes every credential it has (MAN-4),
// are announced once they commit, and each replica's verifier then refuses
// the live tokens of those credentials, and of no other module.
func TestAModulesRevocationsEndItsLiveTokens(t *testing.T) {
	f := setupTokens(t)
	ctx := context.Background()
	bus, dies := f.watchRevocations(t)
	module := f.addModule(t, "k8s-guard", "approved")
	kept := f.issue(t, f.moduleClient(t, f.addModule(t, "k8s-other", "approved"), "production"), f.moduleAPI).AccessToken

	revoked := f.moduleClient(t, module, "production")
	token := f.issue(t, revoked, f.moduleAPI).AccessToken
	if _, err := f.creds.RevokeForModule(ctx, f.omar, module, revoked.thumbprint); err != nil {
		t.Fatal(err)
	}
	bus.announced(t, 1)
	dies(token)

	rotated := f.moduleClient(t, module, "non_production")
	token = f.issue(t, rotated, f.moduleAPI).AccessToken
	_, jwk := clientKey(t, "ES256")
	if _, err := f.creds.RotateForModule(ctx, f.omar, module, rotated.thumbprint, agentid.KeyInput{JWK: jwk}, nil); err != nil {
		t.Fatal(err)
	}
	bus.announced(t, 2)
	dies(token)

	// The module's revocation revokes the rotation's new credential, and
	// another, in the revocation's transaction.
	last := f.moduleClient(t, module, "production")
	token = f.issue(t, last, f.moduleAPI).AccessToken
	revoke := func(id uuid.UUID) error {
		return f.pool.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
			return agentid.NewRetirement(f.opts.Writer, f.opts.Bus, f.opts.Logger).RevokeModule(ctx, tx, id, uuid.MustParse(f.omar.ID), f.clk.Now())
		})
	}
	if err := revoke(module); err != nil {
		t.Fatal(err)
	}
	bus.announced(t, 4)
	dies(token)
	if _, err := f.verifier.Verify(kept); err != nil {
		t.Errorf("another module's token: %v", err)
	}

	// A module's revocation that revokes no credential announces nothing.
	if err := revoke(f.addModule(t, "k8s-empty", "approved")); err != nil {
		t.Fatal(err)
	}
	bus.quiet(t, "a module's revocation without credentials")
}

// itoa writes an integer, as JSON writes it.
func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
