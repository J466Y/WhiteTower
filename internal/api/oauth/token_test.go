package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/api/oauth"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/metrics"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
	"github.com/J466Y/WhiteTower/internal/platform/ratelimit"
)

// endpoint is the token endpoint of a replica, served over HTTP with the
// other OAuth endpoints, on a database of its own whose pool holds eight
// connections, with an agent in service, on a fake clock, and its key set
// running.
type endpoint struct {
	pool     *db.DB
	clk      *clocktest.Fake
	url      string
	registry *prometheus.Registry
	agent    client
	// keyDir is the replica's key directory.
	keyDir string
}

// client is an agent with a credential whose private half the test keeps.
type client struct {
	id  uuid.UUID
	key *ecdsa.PrivateKey
	kid string
}

// limits are the token endpoint's rate limits and slots in a test.
type limits struct {
	addressRate, clientRate   float64
	addressBurst, clientBurst int
	slots                     int
}

// generous limits stop no test.
var generous = limits{addressRate: 1000, addressBurst: 1000, clientRate: 1000, clientBurst: 1000, slots: 2}

func serveEndpoint(t *testing.T, l limits) *endpoint {
	t.Helper()
	e := &endpoint{clk: clocktest.New(time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)), registry: prometheus.NewRegistry()}
	cfg := dbtest.New(t).Config
	cfg.MaxConnections = 8
	pool, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	e.pool = pool
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	writer := audit.NewWriter(eventCatalog, e.clk)
	logger := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	e.keyDir = dir
	writeKey(t, dir, "token.pem")
	held, _, err := keys.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rotation := agentid.NewTokenKeys(agentid.TokenKeysOptions{DB: pool, Clock: e.clk, Writer: writer, Bus: notify.NewMemory(), Logger: logger})
	if err := rotation.Rotate(t.Context(), held); err != nil {
		t.Fatal(err)
	}
	set := agentid.NewKeySet(agentid.KeySetOptions{
		DB: pool, Clock: e.clk, Dir: dir, Logger: logger, Metrics: metrics.NewTokenKeys(prometheus.NewRegistry()),
	})
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { set.Run(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := set.Signer(); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the key set never read its keys: %v", err)
		}
	}
	// The key set waits for its next read on the clock's one timer.
	e.clk.WaitTimers(t, 1)

	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	e.url = srv.URL
	tokens, err := agentid.NewTokens(agentid.TokensOptions{
		DB: pool, Clock: e.clk, Writer: writer, Keys: set, Issuer: e.url, TrustDomain: "example.com",
		Lifetime: 5 * time.Minute, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler = oauth.Handler(e.url, set, oauth.TokenHandler(oauth.TokenOptions{
		Tokens: tokens, Clock: e.clk, Addresses: ratelimit.New(l.addressRate, l.addressBurst),
		Clients: ratelimit.New(l.clientRate, l.clientBurst), Slots: l.slots, Metrics: metrics.NewTokens(e.registry), Logger: logger,
	}))
	e.agent = e.addAgent(t, "invoice-triage", "active")
	return e
}

// exec runs a statement, as plans P1-04 and P1-08 would.
func (e *endpoint) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// addAgent adds an agent in the lifecycle state given, with its governance
// state and a credential of the production environment, as plans P1-04 and
// P1-05 would.
func (e *endpoint) addAgent(t *testing.T, slug, state string) client {
	t.Helper()
	person, useCase, agent := uuid.New(), uuid.New(), uuid.New()
	e.exec(t, `INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name)
		VALUES ($1, 'human', 'https://idp.example.com', $2, 'Olivia Owner')`, person, person.String())
	e.exec(t, `INSERT INTO whitetower.use_cases (id, title, description, business_justification, created_by)
		VALUES ($1, 'Use', 'Use.', 'Use.', $2)`, useCase, person)
	e.exec(t, `INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by, lifecycle_state, harness)
		VALUES ($1, $2, $2, 'An agent.', 'in_house', 'low', $3, $4, $5, '{"framework": "langgraph"}')`, agent, slug, useCase, person, state)
	e.exec(t, `INSERT INTO whitetower.governance_state (agent_id, lifecycle_state, lease_ttl_seconds, attributes, state_version)
		VALUES ($1, $2, 30, jsonb_build_object('risk_tier', 'low', 'owner_id', $3::uuid), whitetower.next_governance_version())`,
		agent, state, person)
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
	e.exec(t, `INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
		VALUES ($1, $2, $3, $4, 'ES256', $3, 'production', $5)`, uuid.New(), agent, kid, jwk, person)
	return client{id: agent, key: private, kid: kid}
}

// assertion signs a client assertion of c for the issuer, with a jti of its
// own.
func (e *endpoint) assertion(t *testing.T, c client) string {
	t.Helper()
	now := e.clk.Now().Unix()
	claims, err := json.Marshal(map[string]any{"iss": c.id, "sub": c.id, "aud": e.url, "jti": uuid.NewString(), "iat": now, "exp": now + 60})
	if err != nil {
		t.Fatal(err)
	}
	return compact(t, c.key, `{"alg":"ES256","kid":"`+c.kid+`","typ":"JWT"}`, string(claims))
}

// compact returns a compact JWS of the header and claims given, signed with
// ES256 by key, or with no signature when key is nil.
func compact(t *testing.T, key *ecdsa.PrivateKey, header, claims string) string {
	t.Helper()
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	var signature []byte
	if key != nil {
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// form is a valid token request of c for the module API, with the changes
// given, as pairs of a parameter and its value, of which an empty value
// removes the parameter.
func (e *endpoint) form(t *testing.T, c client, changes ...string) url.Values {
	t.Helper()
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_assertion_type": {agentid.ClientAssertionType},
		"client_assertion": {e.assertion(t, c)}, "resource": {agentid.ModuleAPI(e.url)},
	}
	for i := 0; i+1 < len(changes); i += 2 {
		if changes[i+1] == "" {
			form.Del(changes[i])
			continue
		}
		form.Set(changes[i], changes[i+1])
	}
	return form
}

// post sends a token request with the body and the content type given.
func (e *endpoint) post(t *testing.T, contentType, body string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, e.url+oauth.TokenPath, strings.NewReader(body))
	if err != nil {
		t.Error(err)
		return answer{}
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return answer{}
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Error(err)
	}
	return answer{status: resp.StatusCode, header: resp.Header, body: got}
}

// request sends a form-encoded token request.
func (e *endpoint) request(t *testing.T, form url.Values) answer {
	t.Helper()
	return e.post(t, "application/x-www-form-urlencoded", form.Encode())
}

// oauthError reads the OAuth error of an answer, which must not be cached.
func oauthError(t *testing.T, name string, a answer) string {
	t.Helper()
	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(a.body, &body); err != nil || a.header.Get("Content-Type") != "application/json" || body.Description == "" {
		t.Errorf("%s: %d %q is not an OAuth error", name, a.status, a.body)
	}
	if a.header.Get("Cache-Control") != "no-store" || a.header.Get("Pragma") != "no-cache" {
		t.Errorf("%s: cacheable: %v", name, a.header)
	}
	return body.Error
}

// refused counts the requests refused for reason.
func (e *endpoint) refused(t *testing.T, reason string) float64 {
	t.Helper()
	families, err := e.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			if f.GetName() == "whitetower_token_requests_refused_total" && m.GetLabel()[0].GetValue() == reason {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// The plan's step 4 and the review's decision on question 7: a standard
// OAuth client library, configured with the client assertion and the
// resource, gets a token for the module API, which a standard verifier
// checks with the JWKS of the metadata. No response is cached.
func TestAStandardClientGetsAnAccessToken(t *testing.T) {
	e := serveEndpoint(t, generous)
	config := clientcredentials.Config{
		ClientID: e.agent.id.String(), TokenURL: e.url + oauth.TokenPath, AuthStyle: oauth2.AuthStyleInParams,
		EndpointParams: url.Values{
			"client_assertion_type": {agentid.ClientAssertionType}, "client_assertion": {e.assertion(t, e.agent)},
			"resource": {agentid.ModuleAPI(e.url)},
		},
	}
	token, err := config.Token(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if token.TokenType != "Bearer" || token.Extra("expires_in") != 300.0 {
		t.Errorf("token type %q, expires in %v", token.TokenType, token.Extra("expires_in"))
	}
	payload, err := oidc.NewRemoteKeySet(t.Context(), e.url+oauth.JWKSPath).VerifySignature(t.Context(), token.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "spiffe://example.com/agent/"+e.agent.id.String() || claims["aud"] != agentid.ModuleAPI(e.url) {
		t.Errorf("claims %v", claims)
	}

	a := e.request(t, e.form(t, e.agent))
	var body map[string]any
	if err := json.Unmarshal(a.body, &body); err != nil || a.status != http.StatusOK || len(body) != 3 || body["token_type"] != "Bearer" ||
		body["expires_in"] != 300.0 || a.header.Get("Cache-Control") != "no-store" || a.header.Get("Pragma") != "no-cache" ||
		a.header.Get("Content-Type") != "application/json" {
		t.Errorf("a token response: %d %v %s", a.status, a.header, a.body)
	}
}

// The review's decision on question 7, and RFC 6749, section 5.2: a request
// that is not a token request of the core is refused, with an OAuth error in
// the core's own words, which repeats nothing that the client sent.
// Unknown parameters are ignored, and a parameter without a value counts as
// omitted, as RFC 6749, section 3.2, requires: an empty scope is none.
func TestTheTokenEndpointRefusesWhatItDoesNotIssue(t *testing.T) {
	e := serveEndpoint(t, generous)
	draft := e.addAgent(t, "draft-bot", "draft")
	form := "application/x-www-form-urlencoded"
	for _, tt := range []struct {
		name, contentType, body string
		status                  int
		code                    string
	}{
		{"a JSON body", "application/json", `{"grant_type":"client_credentials"}`, 400, "invalid_request"},
		{"no content type", "", e.form(t, e.agent).Encode(), 400, "invalid_request"},
		{"a malformed form", form, "grant_type=%zz", 400, "invalid_request"},
		{"a body over 8 KiB", form, e.form(t, e.agent, "padding", strings.Repeat("a", 8<<10)).Encode(), 413, "invalid_request"},
		{"a resource given twice", form, e.form(t, e.agent).Encode() + "&resource=" + url.QueryEscape(agentid.ModuleAPI(e.url)), 400, "invalid_request"},
		{"a grant type given twice", form, e.form(t, e.agent).Encode() + "&grant_type=client_credentials", 400, "invalid_request"},
		{"no grant type", form, e.form(t, e.agent, "grant_type", "").Encode(), 400, "invalid_request"},
		{"an empty grant type", form, e.form(t, e.agent, "grant_type", "").Encode() + "&grant_type=", 400, "invalid_request"},
		{"the password grant", form, e.form(t, e.agent, "grant_type", "password").Encode(), 400, "unsupported_grant_type"},
		{"no assertion type", form, e.form(t, e.agent, "client_assertion_type", "").Encode(), 400, "invalid_client"},
		{"another assertion type", form, e.form(t, e.agent, "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer").Encode(), 400, "invalid_client"},
		{"no assertion", form, e.form(t, e.agent, "client_assertion", "").Encode(), 400, "invalid_client"},
		{"an assertion of alg none", form, e.form(t, e.agent, "client_assertion", compact(t, nil, `{"alg":"none"}`, `{}`)).Encode(), 400, "invalid_client"},
		{"a client_id of another client", form, e.form(t, e.agent, "client_id", uuid.NewString()).Encode(), 400, "invalid_client"},
		{"a scope", form, e.form(t, e.agent, "scope", "admin").Encode(), 400, "invalid_scope"},
		{"no resource", form, e.form(t, e.agent, "resource", "").Encode(), 400, "invalid_request"},
		{"an empty resource", form, e.form(t, e.agent, "resource", "").Encode() + "&resource=", 400, "invalid_request"},
		{"another resource", form, e.form(t, e.agent, "resource", "https://attacker.example/api").Encode(), 400, "invalid_target"},
		{"the issuer as resource", form, e.form(t, e.agent, "resource", e.url).Encode(), 400, "invalid_target"},
		{"a draft agent", form, e.form(t, draft).Encode(), 400, "unauthorized_client"},
		{"an empty scope", form, e.form(t, e.agent).Encode() + "&scope=", 200, ""},
		{"the client's own client_id", form, e.form(t, e.agent, "client_id", e.agent.id.String()).Encode(), 200, ""},
		{"an empty client_id", form, e.form(t, e.agent).Encode() + "&client_id=", 200, ""},
		{"an unknown parameter", form, e.form(t, e.agent, "audience", "https://attacker.example").Encode(), 200, ""},
		{"a form with its charset", form + "; charset=utf-8", e.form(t, e.agent).Encode(), 200, ""},
	} {
		a := e.post(t, tt.contentType, tt.body)
		if a.status != tt.status {
			t.Errorf("%s: %d %s, want %d", tt.name, a.status, a.body, tt.status)
			continue
		}
		if tt.code == "" {
			continue
		}
		if code := oauthError(t, tt.name, a); code != tt.code {
			t.Errorf("%s: %q, want %q", tt.name, code, tt.code)
		}
		for _, sent := range []string{e.agent.id.String(), draft.id.String(), "attacker", "admin", "password", "saml2"} {
			if strings.Contains(string(a.body), sent) {
				t.Errorf("%s: the refusal %s repeats %q", tt.name, a.body, sent)
			}
		}
	}
	if got := e.refused(t, "invalid_client"); got != 5 {
		t.Errorf("%v requests counted as invalid_client, want 5", got)
	}
	if a := get(t, e.url+oauth.TokenPath); a.status != http.StatusMethodNotAllowed {
		t.Errorf("a GET of the token endpoint: %d", a.status)
	}
}

// Security test ST-29: the token endpoint is rate-limited per address
// before authentication, so that a flood of forged requests uses up its own
// address's bucket only, and per client after it, so that only a client that
// proved who it is uses up its own. Both answer 429, with a Retry-After.
func TestTheTokenEndpointIsRateLimitedPerAddressAndPerClient(t *testing.T) {
	e := serveEndpoint(t, limits{addressRate: 1, addressBurst: 3, clientRate: 1, clientBurst: 1, slots: 2})
	other := e.addAgent(t, "support-bot", "active")
	forged := e.form(t, e.agent, "client_assertion", compact(t, other.key, `{"alg":"ES256","kid":"`+e.agent.kid+`"}`,
		`{"iss":"`+e.agent.id.String()+`","sub":"`+e.agent.id.String()+`"}`))
	if a := e.request(t, forged); a.status != http.StatusBadRequest {
		t.Fatalf("a forged assertion: %d %s", a.status, a.body)
	}
	// The forged request used up none of the client's bucket.
	if a := e.request(t, e.form(t, e.agent)); a.status != http.StatusOK {
		t.Fatalf("the client's first request: %d %s", a.status, a.body)
	}
	a := e.request(t, e.form(t, e.agent))
	if a.status != http.StatusTooManyRequests || a.header.Get("Retry-After") != "1" || oauthError(t, "per client", a) != "temporarily_unavailable" {
		t.Errorf("over the client's rate: %d %v %s", a.status, a.header, a.body)
	}
	// The address has used its burst of three: even a malformed request is
	// limited, before anything is read.
	a = e.post(t, "text/plain", "x")
	if a.status != http.StatusTooManyRequests || a.header.Get("Retry-After") != "1" || oauthError(t, "per address", a) != "temporarily_unavailable" {
		t.Errorf("over the address's rate: %d %v %s", a.status, a.header, a.body)
	}
	if got := e.refused(t, "rate_limited"); got != 2 {
		t.Errorf("%v requests counted as rate limited, want 2", got)
	}
	e.clk.Advance(time.Second)
	if a := e.request(t, e.form(t, other)); a.status != http.StatusOK {
		t.Errorf("another client, a second later: %d %s", a.status, a.body)
	}
}

// Security test ST-29: the token endpoint uses a quarter of the pool at
// most. Beyond its slots, a request waits 100 ms, then is refused with 503
// and Retry-After: 1, while a halt still commits on the same pool.
func TestAFloodBeyondTheCapIsRefusedWhileAHaltCommits(t *testing.T) {
	e := serveEndpoint(t, limits{addressRate: 1000, addressBurst: 1000, clientRate: 1000, clientBurst: 1000, slots: 2})
	// A lock on the credentials keeps the requests that hold a slot reading
	// them, as a slow database would.
	conn, err := e.pool.Connect(t.Context(), "holder", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `LOCK TABLE whitetower.machine_credentials IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	held := make(chan answer, 2)
	for range 2 {
		form := e.form(t, e.agent)
		go func() { held <- e.request(t, form) }()
	}
	for deadline := time.Now().Add(10 * time.Second); e.lockWaits(t) < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the requests never waited for the credentials")
		}
	}
	busy := make(chan answer, 1)
	form := e.form(t, e.agent)
	go func() { busy <- e.request(t, form) }()
	// The key set's timer, and the request's wait for a slot.
	e.clk.WaitTimers(t, 2)

	// A halt commits on the pool, whose connections the token endpoint has
	// not taken.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := e.pool.Exec(ctx, `UPDATE whitetower.governance_state SET run_state = 'halted', agent_halt_ids = ARRAY[gen_random_uuid()],
		  state_version = whitetower.next_governance_version() WHERE agent_id = $1`, e.agent.id); err != nil {
		t.Fatalf("the halt: %v", err)
	}

	e.clk.Advance(100 * time.Millisecond)
	a := receive(t, busy)
	if a.status != http.StatusServiceUnavailable || a.header.Get("Retry-After") != "1" || oauthError(t, "busy", a) != "temporarily_unavailable" {
		t.Errorf("a request beyond the cap: %d %v %s", a.status, a.header, a.body)
	}
	if got := e.refused(t, "busy"); got != 1 {
		t.Errorf("%v requests counted as busy, want 1", got)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		// The agent is halted: it still gets tokens for the module API.
		if a := receive(t, held); a.status != http.StatusOK {
			t.Errorf("a request that held a slot: %d %s", a.status, a.body)
		}
	}
}

// The review's decision on question 5: while the replica cannot sign, the
// token endpoint answers every request 503, with Retry-After, before it
// reads the request's form.
func TestTheTokenEndpointIsUnavailableWhileTheReplicaCannotSign(t *testing.T) {
	e := serveEndpoint(t, generous)
	if err := os.Remove(filepath.Join(e.keyDir, "token.pem")); err != nil {
		t.Fatal(err)
	}
	// The key set reads its directory again at its next turn, and finds the
	// active key's private half missing.
	e.clk.Advance(10 * time.Second)
	e.clk.WaitTimers(t, 1)
	for name, a := range map[string]answer{
		"a token request":     e.request(t, e.form(t, e.agent)),
		"a malformed request": e.post(t, "text/plain", "x"),
	} {
		if a.status != http.StatusServiceUnavailable || a.header.Get("Retry-After") != "10" ||
			oauthError(t, name, a) != "temporarily_unavailable" {
			t.Errorf("%s: %d %v %s", name, a.status, a.header, a.body)
		}
	}
	if got := e.refused(t, "unavailable"); got != 2 {
		t.Errorf("%v requests counted as unavailable, want 2", got)
	}
}

// receive returns the answer that answers carries, waiting 10 seconds at
// most.
func receive(t *testing.T, answers <-chan answer) answer {
	t.Helper()
	select {
	case a := <-answers:
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("no answer within 10 seconds")
		return answer{}
	}
}

// lockWaits counts the sessions of the database that wait for a lock.
func (e *endpoint) lockWaits(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
