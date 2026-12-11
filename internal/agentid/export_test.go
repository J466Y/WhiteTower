package agentid

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

// Refresh reads the key directory and the keys' rotation state once, as Run
// does at each turn.
func (s *KeySet) Refresh(ctx context.Context) { s.refresh(ctx) }

// Timings of the rotation, for its tests.
const (
	PromotionDelay    = promotionDelay
	RetiredWindow     = retiredWindow
	SecretPropagation = secretPropagation
	StaleAfter        = staleAfter
)

// SignCompact makes a compact JWS of the protected header and the claims
// given, as JSON texts, signed with key: with ES256 for an ECDSA key, EdDSA
// for an Ed25519 key, HS256 for bytes, and with no signature for nil. It
// checks nothing, so that the tests can make what the core must refuse.
func SignCompact(t testing.TB, key any, header, claims string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	input := enc([]byte(header)) + "." + enc([]byte(claims))
	var signature []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
	case ed25519.PrivateKey:
		signature = ed25519.Sign(k, []byte(input))
	case []byte:
		mac := hmac.New(sha256.New, k)
		mac.Write([]byte(input))
		signature = mac.Sum(nil)
	case nil:
	default:
		t.Fatalf("no signature with a key of type %T", key)
	}
	return input + "." + enc(signature)
}
