package agentid

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// testKeys are keys of every kind that a client may send.
type testKeys struct {
	p256    *ecdsa.PrivateKey
	p384    *ecdsa.PrivateKey
	ed      ed25519.PrivateKey
	rsa     *rsa.PrivateKey
	x25519  *ecdh.PrivateKey
	edPub   ed25519.PublicKey
	p256JWK map[string]any
	edJWK   map[string]any
}

func newTestKeys(t testing.TB) testKeys {
	t.Helper()
	var k testKeys
	var err error
	if k.p256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if k.p384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if k.edPub, k.ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	if k.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if k.x25519, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	point, err := k.p256.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	k.p256JWK = map[string]any{"kty": "EC", "crv": "P-256", "x": b64(point[1:33]), "y": b64(point[33:])}
	k.edJWK = map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64(k.edPub)}
	return k
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// privateBytes is the private scalar of an EC key, as a JWK's d holds it.
func privateBytes(t testing.TB, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pemOf writes one PEM block.
func pemOf(typ string, der []byte, headers map[string]string) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Headers: headers, Bytes: der}))
}

// with returns a copy of jwk with the members given set, or removed when nil.
func with(jwk map[string]any, members ...any) map[string]any {
	c := maps.Clone(jwk)
	for i := 0; i < len(members); i += 2 {
		name, _ := members[i].(string)
		if members[i+1] == nil {
			delete(c, name)
			continue
		}
		c[name] = members[i+1]
	}
	return c
}

func der(t testing.TB, f func() ([]byte, error)) []byte {
	t.Helper()
	b, err := f()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// certificate is a self-signed certificate of key.
func certificate(t testing.TB, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0),
	}
	return der(t, func() ([]byte, error) { return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key) })
}

func TestTheKeysAcceptedAreES256OnP256AndEdDSAOnEd25519(t *testing.T) {
	k := newTestKeys(t)
	p256Thumbprint, err := thumbprintOf(&k.p256.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	edThumbprint, err := thumbprintOf(k.edPub)
	if err != nil {
		t.Fatal(err)
	}
	p256PEM := pemOf("PUBLIC KEY", der(t, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(&k.p256.PublicKey) }), nil)
	edPEM := pemOf("PUBLIC KEY", der(t, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(k.edPub) }), nil)
	for name, tt := range map[string]struct {
		in         KeyInput
		alg        string
		thumbprint string
	}{
		"an EC JWK":                           {KeyInput{JWK: k.p256JWK}, "ES256", p256Thumbprint},
		"an OKP JWK":                          {KeyInput{JWK: k.edJWK}, "EdDSA", edThumbprint},
		"a JWK with every member it may hold": {KeyInput{JWK: with(k.p256JWK, "alg", "ES256", "use", "sig", "key_ops", []any{"verify"}, "kid", p256Thumbprint)}, "ES256", p256Thumbprint},
		"an EC PEM":                           {KeyInput{PEM: &p256PEM}, "ES256", p256Thumbprint},
		"an Ed25519 PEM":                      {KeyInput{PEM: &edPEM}, "EdDSA", edThumbprint},
		"a PEM with CRLF and spaces":          {KeyInput{PEM: new("\r\n  " + strings.ReplaceAll(edPEM, "\n", "\r\n") + "\r\n")}, "EdDSA", edThumbprint},
	} {
		got, err := parseKey(tt.in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Algorithm != tt.alg || got.Thumbprint != tt.thumbprint {
			t.Errorf("%s: %s %s, want %s %s", name, got.Algorithm, got.Thumbprint, tt.alg, tt.thumbprint)
		}
		for _, m := range privateMembers {
			if _, ok := got.JWK[m]; ok {
				t.Errorf("%s: the stored JWK holds %s", name, m)
			}
		}
	}
	// The same key gives the same credential, as a JWK or as a PEM.
	fromJWK, _ := parseKey(KeyInput{JWK: k.p256JWK})
	fromPEM, _ := parseKey(KeyInput{PEM: &p256PEM})
	if !maps.Equal(fromJWK.JWK, fromPEM.JWK) {
		t.Errorf("JWK %v, PEM %v", fromJWK.JWK, fromPEM.JWK)
	}
}

func thumbprintOf(public any) (string, error) {
	key, err := publicKey(public)
	return key.Thumbprint, err
}

// The plan's criterion of step 3: private keys are never accepted by
// mistake, and the refusal says what was given, without repeating it. Every
// other kind of key is refused too.
func TestPrivateKeysAndOtherKindsOfKeyAreRefused(t *testing.T) {
	k := newTestKeys(t)
	point384, err := k.p384.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	p256PEM := pemOf("PUBLIC KEY", der(t, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(&k.p256.PublicKey) }), nil)
	pems := map[string]struct {
		pem  string
		want string
	}{
		"a PKCS #8 private key": {pemOf("PRIVATE KEY", der(t, func() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k.ed) }), nil), "a private key"},
		"a SEC 1 private key":   {pemOf("EC PRIVATE KEY", der(t, func() ([]byte, error) { return x509.MarshalECPrivateKey(k.p256) }), nil), "a private key"},
		"a PKCS #1 private key": {pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k.rsa), nil), "a private key"},
		"an OpenSSH private key": {
			pemOf("OPENSSH PRIVATE KEY", []byte("openssh-key-v1\x00not really"), nil), "a private key",
		},
		"an encrypted private key":     {pemOf("ENCRYPTED PRIVATE KEY", []byte("ciphertext"), nil), "a private key"},
		"a private key after a public": {p256PEM + pemOf("PRIVATE KEY", der(t, func() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k.ed) }), nil), "more than one block"},
		"a certificate":                {pemOf("CERTIFICATE", certificate(t, k.p256), nil), "a certificate"},
		"an RSA public key":            {pemOf("PUBLIC KEY", der(t, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(&k.rsa.PublicKey) }), nil), "an RSA key"},
		"a PKCS #1 RSA public key":     {pemOf("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&k.rsa.PublicKey), nil), "an RSA key"},
		"a P-384 public key":           {pemOf("PUBLIC KEY", der(t, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(&k.p384.PublicKey) }), nil), "an EC key on P-384"},
		"an X25519 public key":         {pemOf("PUBLIC KEY", der(t, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(k.x25519.PublicKey()) }), nil), "an X25519 key"},
		"a block with headers":         {pemOf("PUBLIC KEY", der(t, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(k.edPub) }), map[string]string{"Proc-Type": "4,ENCRYPTED"}), "headers"},
		"a block of another type":      {pemOf("SECRET STUFF", []byte("hidden"), nil), "not a public key"},
		"text before the block":        {"my key:\n" + p256PEM, "not a PEM text"},
		"not PEM at all":               {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample agent@host", "not a PEM text"},
		"a block that is not DER":      {pemOf("PUBLIC KEY", []byte("not DER at all"), nil), "that the core can read"},
		"a PEM text too long":          {strings.Repeat(" ", maxPEM) + p256PEM, "longer than"},
	}
	for name, tt := range pems {
		refused(t, name, KeyInput{PEM: &tt.pem}, tt.want, tt.pem)
	}
	jwks := map[string]struct {
		jwk  map[string]any
		want string
	}{
		"an EC private key":          {with(k.p256JWK, "d", b64(privateBytes(t, k.p256))), "a private key (the JWK holds d)"},
		"an Ed25519 private key":     {with(k.edJWK, "d", b64(k.ed.Seed())), "a private key (the JWK holds d)"},
		"an RSA private key":         {map[string]any{"kty": "RSA", "n": b64(k.rsa.N.Bytes()), "e": "AQAB", "p": b64(k.rsa.Primes[0].Bytes())}, "a private key"},
		"a symmetric key":            {map[string]any{"kty": "oct", "k": b64([]byte("a shared secret of thirty-two by"))}, "a symmetric key"},
		"an RSA public key":          {map[string]any{"kty": "RSA", "n": b64(k.rsa.N.Bytes()), "e": "AQAB"}, "an RSA key"},
		"a P-384 key":                {map[string]any{"kty": "EC", "crv": "P-384", "x": b64(point384[1:49]), "y": b64(point384[49:])}, "an EC key on P-384"},
		"a secp256k1 key":            {with(k.p256JWK, "crv", "secp256k1"), "an EC key on secp256k1"},
		"an X25519 key":              {with(k.edJWK, "crv", "X25519"), "an X25519 key"},
		"an Ed448 key":               {with(k.edJWK, "crv", "Ed448"), "an Ed448 key"},
		"a curve that nobody knows":  {with(k.p256JWK, "crv", "Brainpool-made-up"), "a curve that the core does not accept"},
		"a key type nobody knows":    {with(k.p256JWK, "kty", "Quantum-made-up"), "a key type that the core does not know"},
		"no key type":                {with(k.p256JWK, "kty", nil), "no kty"},
		"a certificate chain":        {with(k.p256JWK, "x5c", []any{b64(certificate(t, k.p256))}), "members that a public key of type EC does not"},
		"an RSA member on an EC key": {with(k.p256JWK, "n", "AQAB"), "members that a public key of type EC does not"},
		"y on an OKP key":            {with(k.edJWK, "y", k.p256JWK["y"]), "members that a public key of type OKP does not"},
		"another algorithm":          {with(k.p256JWK, "alg", "HS256"), "alg must be ES256"},
		"the other algorithm":        {with(k.edJWK, "alg", "ES256"), "alg must be EdDSA"},
		"an encryption key":          {with(k.p256JWK, "use", "enc"), "use must be sig"},
		"a key that signs":           {with(k.p256JWK, "key_ops", []any{"sign", "verify"}), "key_ops must be"},
		"a kid of the client's":      {with(k.p256JWK, "kid", "agent-key-2026-12"), "kid must be its RFC 7638 thumbprint"},
		"x padded":                   {with(k.edJWK, "x", k.edJWK["x"].(string)+"="), "x is not 32 bytes"},
		"x in standard base64":       {with(k.edJWK, "x", base64.StdEncoding.EncodeToString(k.edPub)), "x is not 32 bytes"},
		"x too short":                {with(k.edJWK, "x", b64(k.edPub[:31])), "x is not 32 bytes"},
		"x as a number":              {with(k.edJWK, "x", 42.0), "x is not 32 bytes"},
		"no y":                       {with(k.p256JWK, "y", nil), "y is not 32 bytes"},
		"a point off the curve":      {with(k.p256JWK, "y", k.p256JWK["x"]), "not a point of P-256"},
	}
	for name, tt := range jwks {
		refused(t, name, KeyInput{JWK: tt.jwk}, tt.want, jwkValues(tt.jwk)...)
	}
	refused(t, "no key", KeyInput{}, "a public key is required")
	refused(t, "a JWK and a PEM", KeyInput{JWK: k.p256JWK, PEM: &p256PEM}, "once")
}

// refused fails the test unless the key is refused as Invalid, with a detail
// that contains want and repeats none of the secrets given.
func refused(t *testing.T, name string, in KeyInput, want string, secrets ...string) {
	t.Helper()
	_, err := parseKey(in)
	var r *Refusal
	if !errors.As(err, &r) || r.Kind != Invalid || !strings.Contains(r.Detail, want) {
		t.Errorf("%s: got %v, want a refusal that says %q", name, err, want)
		return
	}
	if leaked := leak(r.Detail, secrets...); leaked != "" {
		t.Errorf("%s: the refusal %q repeats %q", name, r.Detail, leaked)
	}
}

// leak returns a part of a secret, eight characters or more, that the detail
// repeats, or nothing: the lines of a PEM text, or a JWK's values. A part
// that the parser's own text holds is no leak, since a refusal is made of
// that text only.
func leak(detail string, secrets ...string) string {
	for _, s := range secrets {
		for line := range strings.Lines(s) {
			line = strings.TrimSpace(line)
			if len(line) >= 8 && strings.Contains(detail, line) && !strings.Contains(vocabulary(), line) {
				return line
			}
		}
	}
	return ""
}

// vocabulary is every string literal of the parser's source, from which its
// refusals are written.
var vocabulary = sync.OnceValue(func() string {
	file, err := parser.ParseFile(token.NewFileSet(), "publickey.go", nil, 0)
	if err != nil {
		panic(err)
	}
	var b strings.Builder
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				panic(err)
			}
			b.WriteString(s + "\n")
		}
		return true
	})
	return b.String()
})

// jwkValues are the values of a JWK's members, as text.
func jwkValues(jwk map[string]any) []string {
	var values []string
	for _, v := range jwk {
		if s, ok := v.(string); ok {
			values = append(values, s)
			continue
		}
		b, _ := json.Marshal(v)
		values = append(values, string(b))
	}
	return values
}
