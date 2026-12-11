package rest

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// credentialJWK is a new ES256 public key as a JWK, in JSON.
func credentialJWK(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf(`{"kty":"EC","crv":"P-256","x":%q,"y":%q}`, enc(point[1:33]), enc(point[33:]))
}

// credentialPEM is a new EdDSA public key, or private key, as PEM, in JSON.
func credentialPEM(t *testing.T, private bool) string {
	t.Helper()
	public, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	typ, der := "PUBLIC KEY", []byte(nil)
	if private {
		typ = "PRIVATE KEY"
		der, err = x509.MarshalPKCS8PrivateKey(priv)
	} else {
		der, err = x509.MarshalPKIXPublicKey(public)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The credentials of an agent through the API: what each answer carries,
// with only the members of the schema, how each refusal becomes a problem,
// and a private key refused whichever way it is given.
func TestCredentialsThroughTheAPI(t *testing.T) {
	opts, pool := inventoryStore(t, map[string]string{olivia: "Olivia Owner", omar: "Omar Operator"})
	ctx := context.Background()
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	clk := clocktest.New(time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC))
	opts.Credentials = agentid.New(agentid.Options{
		DB: pool, Clock: clk, Writer: audit.NewWriter(eventCatalog, clk), Authorizer: opts.Authorizer, Agents: opts.Inventory,
		Bus: notify.NewMemory(), Logger: opts.Logger,
	})
	agent, useCase := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	owner := uuid.MustParse(olivia)
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO whitetower.use_cases (id, title, description, business_justification, created_by)
		  VALUES ($1, 'Use', 'Use.', 'Use.', $2)`, []any{useCase, owner}},
		{
			`INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by, lifecycle_state, harness)
		  VALUES ($1, 'invoice-triage', 'Invoice triage', 'Sorts invoices.', 'in_house', 'low', $2, $3, 'active', '{"framework": "langgraph"}')`,
			[]any{agent, useCase, owner},
		},
		{`INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by)
		  VALUES (gen_random_uuid(), $1, $2, 'primary', $2)`, []any{agent, owner}},
	} {
		if _, err := pool.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	send := sender(Handler(opts))
	as := func(p auth.Principal) func(method, path, as, body string, header http.Header) result {
		o := opts
		o.Authenticator = fixedAuthenticator{p: p}
		return sender(Handler(o))
	}
	bot := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx, `INSERT INTO whitetower.principals (id, kind, display_name, responsible_principal_id)
		VALUES ($1, 'service_account', 'Key bot', $2)`, bot, uuid.MustParse(omar)); err != nil {
		t.Fatal(err)
	}
	asBot := as(auth.Principal{ID: bot.String(), Kind: auth.ServiceAccount, Name: "Key bot", Roles: []string{"operator"}})
	asScoped := as(auth.Principal{ID: olivia, Kind: auth.Human, Name: "Olivia Owner", Roles: []string{"owner"}, Scopes: []string{"inventory.view"}})
	path := "/agents/" + agent.String() + "/credentials"

	res := send(http.MethodPost, path, olivia, `{"jwk":`+credentialJWK(t)+`,"environment":"non_production","expiresAt":"2027-01-01T00:00:00Z"}`, nil)
	var first gen.Credential
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &first) != nil {
		t.Fatalf("registerAgentCredential: %d %s", res.status, res.body)
	}
	if first.Algorithm != gen.ES256 || first.Environment != gen.NonProduction || first.Status != gen.CredentialStatusActive ||
		len(first.Thumbprint) != 43 || first.ExpiresAt == nil || first.CreatedBy.Type != gen.ActorTypeHuman ||
		first.CreatedBy.Id == nil || first.CreatedBy.Id.String() != olivia || first.RevokedAt != nil || first.RevocationReason != nil {
		t.Fatalf("registered %+v", first)
	}
	var members map[string]any
	if err := json.Unmarshal(res.body, &members); err != nil {
		t.Fatal(err)
	}
	want := []string{"algorithm", "createdAt", "createdBy", "environment", "expiresAt", "publicJwk", "status", "thumbprint"}
	if got := slices.Sorted(maps.Keys(members)); !slices.Equal(got, want) {
		t.Errorf("members %v, want %v", got, want)
	}
	res = send(http.MethodPost, path, olivia, `{"pem":`+credentialPEM(t, false)+`,"environment":"production"}`, nil)
	var second gen.Credential
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &second) != nil || second.Algorithm != gen.EdDSA {
		t.Fatalf("registerAgentCredential, PEM: %d %s", res.status, res.body)
	}

	// A private key is refused, as a PEM block or as a JWK whose private
	// member the API keeps for the check.
	if p := problemOf(t, send(http.MethodPost, path, olivia, `{"pem":`+credentialPEM(t, true)+`,"environment":"production"}`, nil),
		problem.BadRequest); !strings.HasPrefix(p.Detail, "a private key (a PEM PRIVATE KEY block)") {
		t.Errorf("a PEM private key: %q", p.Detail)
	}
	privateJWK := strings.TrimSuffix(credentialJWK(t), "}") + `,"d":"c2VjcmV0"}`
	if p := problemOf(t, send(http.MethodPost, path, olivia, `{"jwk":`+privateJWK+`,"environment":"production"}`, nil),
		problem.BadRequest); !strings.HasPrefix(p.Detail, "a private key (the JWK holds d)") || strings.Contains(p.Detail, "c2VjcmV0") {
		t.Errorf("a JWK private key: %q", p.Detail)
	}
	problemOf(t, send(http.MethodPost, path, olivia, `{"environment":"production"}`, nil), problem.BadRequest)
	if n := countCredentials(t, pool, agent); n != 2 {
		t.Fatalf("%d credentials stored, want 2", n)
	}

	// The list, a page at a time.
	res = send(http.MethodGet, path+"?limit=1", olivia, "", nil)
	var page gen.CredentialList
	if res.status != http.StatusOK || json.Unmarshal(res.body, &page) != nil || len(page.Credentials) != 1 ||
		page.Credentials[0].Thumbprint != second.Thumbprint || page.NextCursor == nil {
		t.Fatalf("listAgentCredentials: %d %s", res.status, res.body)
	}
	res = send(http.MethodGet, path+"?limit=1&cursor="+*page.NextCursor, olivia, "", nil)
	var last gen.CredentialList
	if res.status != http.StatusOK || json.Unmarshal(res.body, &last) != nil || len(last.Credentials) != 1 ||
		last.Credentials[0].Thumbprint != first.Thumbprint || last.NextCursor != nil {
		t.Fatalf("listAgentCredentials, last page: %d %s", res.status, res.body)
	}
	problemOf(t, send(http.MethodGet, path+"?cursor=bm9wZQ", olivia, "", nil), problem.InvalidCursor)

	// A rotation answers the new credential; the old one is revoked.
	res = send(http.MethodPost, path+"/"+first.Thumbprint+"/rotate", olivia, `{"jwk":`+credentialJWK(t)+`}`, nil)
	var rotated gen.Credential
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &rotated) != nil || rotated.Environment != gen.NonProduction ||
		rotated.Thumbprint == first.Thumbprint {
		t.Fatalf("rotateAgentCredential: %d %s", res.status, res.body)
	}
	problemOf(t, send(http.MethodPost, path+"/"+first.Thumbprint+"/rotate", olivia, `{"jwk":`+credentialJWK(t)+`}`, nil), problem.Conflict)
	problemOf(t, send(http.MethodPost, path+"/"+strings.Repeat("A", 43)+"/revoke", olivia, "", nil), problem.NotFound)

	// A service account revokes, and does nothing else.
	res = asBot(http.MethodPost, path+"/"+second.Thumbprint+"/revoke", "", "", nil)
	var revoked gen.Credential
	if res.status != http.StatusOK || json.Unmarshal(res.body, &revoked) != nil || revoked.Status != gen.CredentialStatusRevoked ||
		revoked.RevocationReason == nil || *revoked.RevocationReason != gen.CredentialRevocationReasonRevoked ||
		revoked.RevokedBy == nil || revoked.RevokedBy.Type != gen.ActorTypeServiceAccount {
		t.Fatalf("revokeAgentCredential by a service account: %d %s", res.status, res.body)
	}
	problemOf(t, send(http.MethodPost, path+"/"+second.Thumbprint+"/revoke", olivia, "", nil), problem.Conflict)
	if p := problemOf(t, asBot(http.MethodPost, path, "", `{"jwk":`+credentialJWK(t)+`,"environment":"production"}`, nil),
		problem.Forbidden); p.Detail != "only a person may register an agent's credentials: a service account may only revoke one" {
		t.Errorf("a service account registers: %q", p.Detail)
	}
	problemOf(t, asBot(http.MethodGet, path, "", "", nil), problem.Forbidden)

	// Another owner, a token without the scope, and an agent that does not
	// exist.
	problemOf(t, send(http.MethodGet, path, otto, "", nil), problem.Forbidden)
	problemOf(t, asScoped(http.MethodGet, path, "", "", nil), problem.Forbidden)
	problemOf(t, send(http.MethodGet, "/agents/"+uuid.NewString()+"/credentials", olivia, "", nil), problem.NotFound)
}

// countCredentials counts the agent's credentials.
func countCredentials(t *testing.T, pool *db.DB, agent uuid.UUID) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM whitetower.machine_credentials WHERE agent_id = $1`, agent).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
