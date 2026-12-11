package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	modulev1alpha1 "github.com/J466Y/WhiteTower/pkg/moduleapi/whitetower/module/v1alpha1"
	"github.com/J466Y/WhiteTower/pkg/moduleapi/whitetower/module/v1alpha1/modulev1alpha1connect"
)

// Plan P1-05, steps 4 and 6: the server issues an agent an access token for
// the module API at its token endpoint, with the issuer and the trust domain
// of its settings, and its module API takes that token.
func TestTheServerIssuesTokensThatItsModuleAPITakes(t *testing.T) {
	d := dbtest.New(t)
	s := startServeOn(t, d)
	pool := d.Open(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// An active agent with a credential, as plans P1-04 and P1-05 would
	// make them.
	person, useCase, agent := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name)
		VALUES ($1, 'human', 'https://idp.example.com', $2, 'Olivia Owner')`, person, person.String())
	exec(`INSERT INTO whitetower.use_cases (id, title, description, business_justification, created_by)
		VALUES ($1, 'Use', 'Use.', 'Use.', $2)`, useCase, person)
	exec(`INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by, lifecycle_state, harness)
		VALUES ($1, 'invoice-triage', 'invoice-triage', 'An agent.', 'in_house', 'low', $2, $3, 'active', '{"framework": "langgraph"}')`,
		agent, useCase, person)
	exec(`INSERT INTO whitetower.governance_state (agent_id, lifecycle_state, lease_ttl_seconds, attributes, state_version)
		VALUES ($1, 'active', 30, jsonb_build_object('risk_tier', 'low', 'owner_id', $2::uuid), whitetower.next_governance_version())`,
		agent, person)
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
	exec(`INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
		VALUES ($1, $2, $3, $4, 'ES256', $3, 'production', $5)`, uuid.New(), agent, kid, jwk, person)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: private},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}

	// The server makes its token key active on its own: until then, it
	// answers 503.
	const issuer = "https://whitetower-machine.test"
	var body []byte
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		now := time.Now().Unix()
		claims, err := json.Marshal(map[string]any{"iss": agent, "sub": agent, "aud": issuer, "jti": uuid.NewString(), "iat": now, "exp": now + 60})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign(claims)
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := insecure.PostForm(s.machine+"/oauth2/token", url.Values{
			"grant_type": {"client_credentials"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion": {assertion}, "resource": {issuer + "/module-api"},
		})
		if err != nil {
			t.Fatal(err)
		}
		body, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusOK {
			break
		}
		if resp.StatusCode != http.StatusServiceUnavailable || time.Now().After(deadline) {
			t.Fatalf("the token endpoint answered %s %s; the server logged:\n%s", resp.Status, body, s.logs)
		}
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		t.Fatal(err)
	}
	parsed, err := jose.ParseSigned(token.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(parsed.UnsafePayloadWithoutVerification(), &claims); err != nil {
		t.Fatal(err)
	}
	if claims["iss"] != issuer || claims["sub"] != "spiffe://whitetower.test/agent/"+agent.String() || claims["aud"] != issuer+"/module-api" {
		t.Errorf("the token's claims %v", claims)
	}

	client := modulev1alpha1connect.NewMetaServiceClient(insecure, s.machine)
	req := connect.NewRequest(&modulev1alpha1.GetServerInfoRequest{})
	req.Header().Set("Authorization", "Bearer "+token.AccessToken)
	if _, err := client.GetServerInfo(context.Background(), req); err != nil {
		t.Errorf("the module API refused the token: %v", err)
	}
	forged := connect.NewRequest(&modulev1alpha1.GetServerInfoRequest{})
	forged.Header().Set("Authorization", "Bearer "+token.AccessToken[:strings.LastIndex(token.AccessToken, ".")+1]+"AAAA")
	if _, err := client.GetServerInfo(context.Background(), forged); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("a token with another signature: %v", err)
	}
}
