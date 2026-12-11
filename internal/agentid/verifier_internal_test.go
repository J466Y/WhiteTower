package agentid

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
)

// testTrustDomain is the trust domain of the tests' SPIFFE subjects.
const testTrustDomain = "example.com"

// verifierFixture is the module API's verifier, with a key set that holds
// one key, as a replica holds the keys of its JWKS, on a fake clock.
type verifierFixture struct {
	clk      *clocktest.Fake
	key      *ecdsa.PrivateKey
	kid      string
	keys     *KeySet
	verifier *Verifier
	revoked  string // a credential revoked recently
}

func newVerifierFixture(t testing.TB) *verifierFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := keys.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &verifierFixture{clk: clocktest.New(time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)), key: key, kid: kid}
	f.revoked = b64([]byte("revoked-credential-0123456789abc"))
	f.keys = &KeySet{clk: f.clk}
	f.held("")
	f.verifier = NewVerifier(VerifierOptions{Keys: f.keys, Clock: f.clk, Issuer: testIssuer, TrustDomain: testTrustDomain})
	return f
}

// held sets what the replica read now: its key, and why it cannot sign.
func (f *verifierFixture) held(reason string) {
	f.keys.state.Store(&keyState{
		readAt: f.clk.Now(), reason: reason,
		verifiers: map[string]crypto.PublicKey{f.kid: &f.key.PublicKey}, revoked: map[string]bool{f.revoked: true},
	})
}

// agentClaims are the claims of an agent's token, as the core issues it now.
func (f *verifierFixture) agentClaims() map[string]any {
	now := f.clk.Now().Unix()
	return map[string]any{
		"iss": testIssuer, "sub": "spiffe://" + testTrustDomain + "/agent/" + testClient.String(), "aud": ModuleAPI(testIssuer),
		"client_id": testClient.String(), "exp": now + 300, "iat": now, "jti": "0193a0b2-7c3d-4e4f-8a5b-6c7d8e9f0a1b",
		"wt_agent_id": testClient.String(), "wt_env": "production", "wt_risk_tier": "low",
		"wt_owner": "0193a0b2-7c3d-7e4f-8a5b-000000000001", "wt_state_version": 42, "wt_credential": testKid,
	}
}

// moduleClaims are the claims of a module's token.
func (f *verifierFixture) moduleClaims() map[string]any {
	c := f.agentClaims()
	c["sub"] = "spiffe://" + testTrustDomain + "/module/" + testClient.String()
	delete(c, "wt_agent_id")
	delete(c, "wt_risk_tier")
	delete(c, "wt_owner")
	return c
}

// header is the protected header of the core's tokens.
func (f *verifierFixture) header() string {
	return `{"alg":"ES256","kid":"` + f.kid + `","typ":"at+jwt"}`
}

// token signs the claims with the replica's key, under the header given.
func (f *verifierFixture) token(t testing.TB, header string, claims map[string]any) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return SignCompact(t, f.key, header, string(body))
}

// changed returns the claims with the changes given, as pairs of a name and
// a value: a nil value removes the claim.
func changed(claims map[string]any, changes ...any) map[string]any {
	out := maps.Clone(claims)
	for i := 0; i < len(changes); i += 2 {
		name := changes[i].(string)
		if changes[i+1] == nil {
			delete(out, name)
			continue
		}
		out[name] = changes[i+1]
	}
	return out
}

// The plan's step 6: the module API accepts the tokens that the core
// issues, agents' and modules', and tells who holds them.
func TestTheVerifierAcceptsTheTokensThatTheCoreIssues(t *testing.T) {
	f := newVerifierFixture(t)
	now := f.clk.Now()
	got, err := f.verifier.Verify(f.token(t, f.header(), f.agentClaims()))
	if err != nil {
		t.Fatal(err)
	}
	want := AccessToken{
		Subject: "spiffe://example.com/agent/" + testClient.String(), Kind: "agent", ClientID: testClient, Environment: "production",
		StateVersion: 42, ID: "0193a0b2-7c3d-4e4f-8a5b-6c7d8e9f0a1b", ExpiresAt: time.Unix(now.Unix()+300, 0),
	}
	if *got != want {
		t.Errorf("agent's token %+v, want %+v", got, want)
	}
	got, err = f.verifier.Verify(f.token(t, f.header(), f.moduleClaims()))
	if err != nil || got.Kind != "module" || got.ClientID != testClient || got.Subject != "spiffe://example.com/module/"+testClient.String() {
		t.Errorf("module's token %+v, %v", got, err)
	}
	for name, header := range map[string]string{
		"typ in its long form": `{"alg":"ES256","kid":"` + f.kid + `","typ":"application/at+jwt"}`,
		"typ in upper case":    `{"typ":"AT+JWT","alg":"ES256","kid":"` + f.kid + `"}`,
	} {
		if _, err := f.verifier.Verify(f.token(t, header, f.agentClaims())); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A token of the last second of its life, and one issued within the
	// clocks' skew ahead, are accepted.
	if _, err := f.verifier.Verify(f.token(t, f.header(), changed(f.agentClaims(), "exp", now.Unix()+1))); err != nil {
		t.Errorf("a token of the last second: %v", err)
	}
	if _, err := f.verifier.Verify(f.token(t, f.header(), changed(f.agentClaims(), "iat", now.Add(clockSkew).Unix()))); err != nil {
		t.Errorf("a token issued within the skew: %v", err)
	}
	// While the replica has no active key, it still verifies with the keys
	// of its JWKS, which it still serves.
	f.held(reasonNoActiveKey)
	if _, err := f.verifier.Verify(f.token(t, f.header(), f.agentClaims())); err != nil {
		t.Errorf("with no active key: %v", err)
	}
}

// Security test ST-26: the verifier refuses an algorithm other than ES256,
// a token signed with HMAC keyed with the public key, and the type of the
// client assertions. Security test ST-27: it refuses a token for any other
// audience than the module API. It refuses any other claim that the core
// does not write, and a token of a credential revoked recently.
func TestTheVerifierRefusesWhatTheCoreDoesNotIssue(t *testing.T) {
	f := newVerifierFixture(t)
	now := f.clk.Now().Unix()
	agent, module := f.agentClaims(), f.moduleClaims()
	der, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public, err := keys.PublicJWK(&f.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	point, err := f.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(agent)
	if err != nil {
		t.Fatal(err)
	}
	valid := f.token(t, f.header(), agent)
	forged := strings.Split(valid, ".")
	forged[1] = b64([]byte(strings.Replace(string(body), `"wt_env":"production"`, `"wt_env":"non_production"`, 1)))
	headerOf := func(alg, typ string) string {
		return `{"alg":"` + alg + `","kid":"` + f.kid + `","typ":"` + typ + `"}`
	}
	sign := func(header string, claims map[string]any) string { return f.token(t, header, claims) }
	tokens := map[string]string{
		"the algorithm none":                  SignCompact(t, nil, headerOf("none", "at+jwt"), string(body)),
		"HS256 keyed with the JWK":            SignCompact(t, jwk, headerOf("HS256", "at+jwt"), string(body)),
		"HS256 keyed with the DER":            SignCompact(t, der, headerOf("HS256", "at+jwt"), string(body)),
		"HS256 keyed with the point":          SignCompact(t, point, headerOf("HS256", "at+jwt"), string(body)),
		"EdDSA under the replica's kid":       SignCompact(t, ed, headerOf("EdDSA", "at+jwt"), string(body)),
		"ES384":                               sign(headerOf("ES384", "at+jwt"), agent),
		"the assertions' typ":                 sign(headerOf("ES256", "JWT"), agent),
		"no typ":                              sign(`{"alg":"ES256","kid":"`+f.kid+`"}`, agent),
		"an unknown kid":                      sign(`{"alg":"ES256","kid":"`+testKid+`","typ":"at+jwt"}`, agent),
		"an embedded key":                     sign(`{"alg":"ES256","kid":"`+f.kid+`","typ":"at+jwt","jwk":`+string(jwk)+`}`, agent),
		"a member of no standard":             sign(`{"alg":"ES256","kid":"`+f.kid+`","typ":"at+jwt","x-scope":"admin"}`, agent),
		"another key under the replica's kid": SignCompact(t, other, f.header(), string(body)),
		"claims changed after signing":        strings.Join(forged, "."),
		"too long":                            sign(f.header(), changed(agent, "pad", strings.Repeat("a", 4<<10))),
		"act":                                 sign(f.header(), changed(agent, "act", map[string]any{"sub": "someone"})),
		"may_act":                             sign(f.header(), changed(agent, "may_act", map[string]any{"sub": "someone"})),
		"another issuer":                      sign(f.header(), changed(agent, "iss", "https://attacker.example")),
		"no issuer":                           sign(f.header(), changed(agent, "iss", nil)),
		"another audience":                    sign(f.header(), changed(agent, "aud", "https://tools.example.com/mcp")),
		"the issuer as audience":              sign(f.header(), changed(agent, "aud", testIssuer)),
		"an audience that is a list":          sign(f.header(), changed(agent, "aud", []string{ModuleAPI(testIssuer)})),
		"no exp":                              sign(f.header(), changed(agent, "exp", nil)),
		"no iat":                              sign(f.header(), changed(agent, "iat", nil)),
		"an exp that is a string":             sign(f.header(), changed(agent, "exp", fmt.Sprint(now+300))),
		"an exp that is now":                  sign(f.header(), changed(agent, "exp", now)),
		"an exp that passed":                  sign(f.header(), changed(agent, "iat", now-300, "exp", now-1)),
		"an iat beyond the skew":              sign(f.header(), changed(agent, "iat", now+61, "exp", now+300)),
		"an exp before its iat":               sign(f.header(), changed(agent, "iat", now+30, "exp", now+20)),
		"a lifetime over 15 minutes":          sign(f.header(), changed(agent, "iat", now-10, "exp", now+15*60)),
		"a subject of another trust domain":   sign(f.header(), changed(agent, "sub", "spiffe://attacker.example/agent/"+testClient.String())),
		"a trust domain that is a prefix":     sign(f.header(), changed(agent, "sub", "spiffe://example.com.attacker.example/agent/"+testClient.String())),
		"a subject that is a person":          sign(f.header(), changed(agent, "sub", "spiffe://example.com/user/"+testClient.String())),
		"a subject in upper case":             sign(f.header(), changed(agent, "sub", "spiffe://example.com/agent/"+strings.ToUpper(testClient.String()))),
		"a subject with more path":            sign(f.header(), changed(agent, "sub", "spiffe://example.com/agent/"+testClient.String()+"/x")),
		"a subject that is the client ID":     sign(f.header(), changed(agent, "sub", testClient.String())),
		"a subject without its trust domain":  sign(f.header(), changed(agent, "sub", "agent/"+testClient.String())),
		"no subject":                          sign(f.header(), changed(agent, "sub", nil)),
		"another client_id":                   sign(f.header(), changed(agent, "client_id", uuid.Nil.String())),
		"no client_id":                        sign(f.header(), changed(agent, "client_id", nil)),
		"an agent's token without its ID":     sign(f.header(), changed(agent, "wt_agent_id", nil)),
		"an agent's token with another ID":    sign(f.header(), changed(agent, "wt_agent_id", uuid.Nil.String())),
		"a module's token with an agent ID":   sign(f.header(), changed(module, "wt_agent_id", testClient.String())),
		"a module's token with a null ID":     sign(f.header(), changed(module, "wt_agent_id", json.RawMessage("null"))),
		"another environment":                 sign(f.header(), changed(agent, "wt_env", "staging")),
		"no environment":                      sign(f.header(), changed(agent, "wt_env", nil)),
		"a state version that is a string":    sign(f.header(), changed(agent, "wt_state_version", "42")),
		"a negative state version":            sign(f.header(), changed(agent, "wt_state_version", -1)),
		"a state version with a fraction":     sign(f.header(), changed(agent, "wt_state_version", 4.5)),
		"no state version":                    sign(f.header(), changed(agent, "wt_state_version", nil)),
		"a jti that is no UUID":               sign(f.header(), changed(agent, "jti", "a-1")),
		"no jti":                              sign(f.header(), changed(agent, "jti", nil)),
		"no credential":                       sign(f.header(), changed(agent, "wt_credential", nil)),
		"a credential that is no thumbprint":  sign(f.header(), changed(agent, "wt_credential", "key-1")),
		"a credential revoked recently":       sign(f.header(), changed(agent, "wt_credential", f.revoked)),
		"a claim given twice": SignCompact(t, f.key, f.header(),
			strings.Replace(string(body), `"wt_env":"production"`, `"wt_env":"production","wt_env":"non_production"`, 1)),
		"claims that are no object": SignCompact(t, f.key, f.header(), `["`+testClient.String()+`"]`),
	}
	known := literals(t, "verifier.go")
	for name, token := range tokens {
		got, err := f.verifier.Verify(token)
		if !errors.Is(err, ErrTokenRefused) {
			t.Errorf("%s: %+v, %v, want a refusal", name, got, err)
			continue
		}
		fixedText(t, name, err, ErrTokenRefused, known)
	}
}

// The review's decision on question 5: while the replica's JWKS would
// answer 503, because its keys are stale or it lacks the active key's
// private half, the verifier accepts no token, and says that it cannot
// answer.
func TestTheVerifierAnswersForNothingWhenItsJWKSWouldNot(t *testing.T) {
	f := newVerifierFixture(t)
	token := f.token(t, f.header(), f.agentClaims())
	f.clk.Advance(staleAfter)
	if _, err := f.verifier.Verify(token); err != nil {
		t.Fatalf("read %s ago: %v", staleAfter, err)
	}
	f.clk.Advance(time.Millisecond)
	if _, err := f.verifier.Verify(token); !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("stale keys: %v, want the keys unavailable", err)
	}
	f.held(reasonPrivateKeyMissing)
	if _, err := f.verifier.Verify(token); !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("the active key's private half missing: %v, want the keys unavailable", err)
	}
	f.keys.state.Store(nil)
	if _, err := f.verifier.Verify(token); !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("before the first read: %v, want the keys unavailable", err)
	}
}
