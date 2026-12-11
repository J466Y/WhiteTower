package agentid

import (
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// Security test ST-30: whatever text a client sends as its assertion, the
// parser refuses it as an invalid client in the core's own words, or
// accepts an assertion whose header holds only an algorithm of the
// allow-list, a kid in the form of a thumbprint and a typ, which embeds no
// key, and which names its client by its canonical ID.
func FuzzParseAssertion(f *testing.F) {
	k := newTestKeys(f)
	for _, seed := range []string{
		unsigned(headerWith(""), clientClaims),
		unsigned(headerWith(`,"typ":"JWT"`), clientClaims),
		unsigned(`{"alg":"EdDSA","kid":"`+testKid+`","typ":"client-authentication+jwt"}`, clientClaims),
		SignCompact(f, k.p256, headerWith(`,"typ":"JWT"`), clientClaims),
		SignCompact(f, k.ed, `{"alg":"EdDSA","kid":"`+testKid+`"}`, clientClaims),
		SignCompact(f, nil, `{"alg":"none"}`, clientClaims),
		unsigned(headerWith(`,"jwk":{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"}`), clientClaims),
		unsigned(headerWith(`,"x5c":["MIIB"]`), clientClaims),
		unsigned(headerWith(`,"alg":"none"`), clientClaims),
		unsigned(headerWith(""), `{"iss":"a","sub":"a"}`),
		unsigned(headerWith(""), clientClaims[:len(clientClaims)-1]+`,"iss":"x"}`),
		"", ".", "..", "...", "a.b.c",
	} {
		f.Add(seed)
	}
	known := literals(f, "assertion.go")
	f.Fuzz(func(t *testing.T, compact string) {
		a, err := ParseAssertion(compact)
		if err != nil {
			if !errors.Is(err, ErrInvalidClient) {
				t.Fatalf("%v, want an invalid client", err)
			}
			fixedText(t, "the refusal", err, ErrInvalidClient, known)
			return
		}
		if len(compact) > MaxAssertionBytes {
			t.Fatalf("accepted an assertion of %d bytes", len(compact))
		}
		if !slices.Contains(assertionAlgorithms, jose.SignatureAlgorithm(a.alg)) || !isThumbprint(a.kid) {
			t.Fatalf("accepted the alg %q and the kid %q", a.alg, a.kid)
		}
		if len(a.jws.Signatures) != 1 {
			t.Fatalf("accepted %d signatures", len(a.jws.Signatures))
		}
		protected := a.jws.Signatures[0].Protected
		_, chain := protected.Certificates(x509.VerifyOptions{})
		if protected.JSONWebKey != nil || !errors.Is(chain, jose.ErrMissingX5cHeader) || protected.Nonce != "" ||
			protected.Algorithm != a.alg || protected.KeyID != a.kid {
			t.Fatalf("accepted the header %+v", protected)
		}
		for name := range protected.ExtraHeaders {
			if name != "typ" {
				t.Fatalf("accepted the header member %q", name)
			}
		}
		members, err := objectMembers(a.jws.UnsafePayloadWithoutVerification())
		if err != nil {
			t.Fatalf("accepted claims that are not an object: %v", err)
		}
		iss, _ := claims(members).str("iss")
		if iss != a.ClientID.String() || strings.ToLower(iss) != iss {
			t.Fatalf("accepted the issuer %q as the client %s", iss, a.ClientID)
		}
	})
}

// Whatever text a module sends as its access token, the verifier refuses it
// in the core's own words, or accepts a token that the replica's key
// signed, which names a holder of the trust domain and has not expired.
func FuzzVerify(f *testing.F) {
	v := newVerifierFixture(f)
	agent, module := v.agentClaims(), v.moduleClaims()
	for _, seed := range []string{
		v.token(f, v.header(), agent),
		v.token(f, v.header(), module),
		v.token(f, `{"alg":"ES256","kid":"`+v.kid+`","typ":"JWT"}`, agent),
		v.token(f, v.header(), changed(agent, "wt_credential", nil)),
		v.token(f, v.header(), changed(agent, "aud", "https://tools.example.com/mcp")),
		SignCompact(f, nil, `{"alg":"none","typ":"at+jwt"}`, `{}`),
		"", "..", "a.b.c",
	} {
		f.Add(seed)
	}
	known := literals(f, "verifier.go")
	now := v.clk.Now()
	f.Fuzz(func(t *testing.T, token string) {
		got, err := v.verifier.Verify(token)
		if err != nil {
			if !errors.Is(err, ErrTokenRefused) {
				t.Fatalf("%v, want a refusal", err)
			}
			fixedText(t, "the refusal", err, ErrTokenRefused, known)
			return
		}
		if (got.Kind != "agent" && got.Kind != "module") || got.Subject != "spiffe://"+testTrustDomain+"/"+got.Kind+"/"+got.ClientID.String() ||
			!got.ExpiresAt.After(now) || got.StateVersion < 0 {
			t.Fatalf("accepted %+v", got)
		}
	})
}
