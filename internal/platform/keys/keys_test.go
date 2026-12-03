package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePEM(t *testing.T, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadEd25519(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadEd25519(writePEM(t, "PRIVATE KEY", der))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := k.Sign([]byte("checkpoint"))
	if err != nil || !ed25519.Verify(k.PublicKey(), []byte("checkpoint"), signature) {
		t.Fatalf("the signature does not verify: %v", err)
	}
	if k.Algorithm() != "EdDSA" || k.PublicJWK()["kty"] != "OKP" || k.PublicJWK()["crv"] != "Ed25519" {
		t.Fatalf("JWK %v", k.PublicJWK())
	}
	if _, ok := k.PublicJWK()["d"]; ok {
		t.Fatal("the public JWK holds the private key")
	}
}

// The example of RFC 8037, appendix A.3: the thumbprint of its Ed25519 key.
func TestTheIDIsTheRFC7638Thumbprint(t *testing.T) {
	seed, err := base64.RawURLEncoding.DecodeString("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
	if err != nil {
		t.Fatal(err)
	}
	k := NewEd25519(ed25519.NewKeyFromSeed(seed))
	if x := k.PublicJWK()["x"]; x != "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" {
		t.Fatalf("x %s", x)
	}
	if id := k.ID(); id != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("ID %s", id)
	}
}

func TestLoadEd25519RefusesOtherKeys(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		path string
		want string
	}{
		"an ECDSA key":   {writePEM(t, "PRIVATE KEY", pkcs8), "not an Ed25519 private key"},
		"a SEC 1 key":    {writePEM(t, "EC PRIVATE KEY", sec1), "PKCS #8"},
		"a missing file": {filepath.Join(t.TempDir(), "none.pem"), "none.pem"},
	} {
		if _, err := LoadEd25519(tt.path); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", name, err, tt.want)
		}
	}
}

// The thumbprints of public keys: the EC key of RFC 7517, appendix A.1, and
// the Ed25519 key of RFC 8037, appendix A.3, whose thumbprints go-jose
// computes alike.
func TestTheThumbprintOfAPublicKeyIsItsRFC7638Thumbprint(t *testing.T) {
	coordinate := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	point := append([]byte{4}, coordinate("MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4")...)
	point = append(point, coordinate("4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM")...)
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	seed := coordinate("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
	ed, _ := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	for name, tt := range map[string]struct {
		public     any
		jwk        map[string]string
		thumbprint string
	}{
		"an EC key on P-256": {ec, map[string]string{
			"kty": "EC", "crv": "P-256",
			"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}, "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"},
		"an Ed25519 key": {ed, map[string]string{
			"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
		}, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"},
	} {
		jwk, err := PublicJWK(tt.public)
		if err != nil || !maps.Equal(jwk, tt.jwk) {
			t.Errorf("%s: JWK %v, %v", name, jwk, err)
		}
		if got, err := Thumbprint(tt.public); err != nil || got != tt.thumbprint {
			t.Errorf("%s: thumbprint %s, %v", name, got, err)
		}
	}
}

func TestOnlyEd25519AndP256KeysHaveAThumbprint(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, public := range map[string]any{
		"a P-384 key":            &p384.PublicKey,
		"an RSA key":             &rsaKey.PublicKey,
		"a short Ed25519 key":    ed25519.PublicKey(make([]byte, 31)),
		"an Ed25519 private key": ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)),
		"no key at all":          nil,
	} {
		if _, err := Thumbprint(public); err == nil {
			t.Errorf("%s: got a thumbprint", name)
		}
	}
}
