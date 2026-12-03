package agentid

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"testing"
)

// Whatever a PEM text holds, the parser refuses it as Invalid without
// repeating any of its lines, or accepts a public key of a kind accepted,
// whose JWK holds no private member and reads back as the same key.
func FuzzParsePEM(f *testing.F) {
	k := newTestKeys(f)
	for _, seed := range []string{
		pemOf("PUBLIC KEY", der(f, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(&k.p256.PublicKey) }), nil),
		pemOf("PUBLIC KEY", der(f, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(k.edPub) }), nil),
		pemOf("PUBLIC KEY", der(f, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(&k.rsa.PublicKey) }), nil),
		pemOf("PUBLIC KEY", der(f, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(k.x25519.PublicKey()) }), nil),
		pemOf("PRIVATE KEY", der(f, func() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k.ed) }), nil),
		pemOf("EC PRIVATE KEY", der(f, func() ([]byte, error) { return x509.MarshalECPrivateKey(k.p256) }), nil),
		pemOf("CERTIFICATE", certificate(f, k.p256), nil),
		pemOf("PUBLIC KEY", []byte{0x30, 0x00}, map[string]string{"Proc-Type": "4,ENCRYPTED"}),
		"-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n",
		"", "-----BEGIN ", "\x00\xff",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, err := parseKey(KeyInput{PEM: &text})
		checkParsed(t, got, err, text)
	})
}

// Whatever JSON a JWK holds, the parser refuses it as Invalid without
// repeating any of its values, or accepts a public key of a kind accepted,
// whose JWK holds no private member and reads back as the same key.
func FuzzParseJWK(f *testing.F) {
	k := newTestKeys(f)
	for _, seed := range []map[string]any{
		k.p256JWK, k.edJWK,
		with(k.p256JWK, "d", "AAAA"), with(k.edJWK, "k", "AAAA"), with(k.p256JWK, "x5c", []any{"AAAA"}),
		with(k.p256JWK, "alg", "ES256", "use", "sig", "key_ops", []any{"verify"}),
		{"kty": "RSA", "n": "AQAB", "e": "AQAB"},
		{"kty": "EC", "crv": "P-384"},
		{"kty": 7},
		{},
	} {
		b, err := json.Marshal(seed)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var jwk map[string]any
		if json.Unmarshal(raw, &jwk) != nil || jwk == nil {
			return
		}
		got, err := parseKey(KeyInput{JWK: jwk})
		checkParsed(t, got, err, jwkValues(jwk)...)
	})
}

// checkParsed checks what the parser made of an input whose secrets are
// given.
func checkParsed(t *testing.T, got PublicKey, err error, secrets ...string) {
	t.Helper()
	if err != nil {
		var r *Refusal
		if !errors.As(err, &r) || r.Kind != Invalid {
			t.Fatalf("%v, want an Invalid refusal", err)
		}
		if leaked := leak(r.Detail, secrets...); leaked != "" {
			t.Fatalf("the refusal %q repeats %q", r.Detail, leaked)
		}
		return
	}
	if got.Algorithm != "ES256" && got.Algorithm != "EdDSA" {
		t.Fatalf("accepted a key of algorithm %q", got.Algorithm)
	}
	for _, m := range privateMembers {
		if _, ok := got.JWK[m]; ok {
			t.Fatalf("the JWK %v holds %s", got.JWK, m)
		}
	}
	jwk := make(map[string]any, len(got.JWK))
	for name, v := range got.JWK {
		jwk[name] = v
	}
	again, err := parseKey(KeyInput{JWK: jwk})
	if err != nil || again.Thumbprint != got.Thumbprint || !maps.Equal(again.JWK, got.JWK) {
		t.Fatalf("the JWK %v reads back as %+v, %v", got.JWK, again, err)
	}
}
