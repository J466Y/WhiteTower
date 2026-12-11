package agentid

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/J466Y/WhiteTower/internal/platform/keys"
)

// The public keys that credentials hold (plan P1-05, step 3; AID-02): an
// ES256 key on P-256 or an EdDSA key on Ed25519, given as a JWK or as a PEM
// SubjectPublicKeyInfo. White Tower never holds an agent's private key, so a
// private key, in either form, is refused, and so is every other kind of
// key, whatever it carries besides (threat model, T-21). A refusal names the
// kind of key it was given, from the fixed lists below, and never repeats
// what the client sent: neither key material, nor a PEM block, nor a JWK
// member's value.

// PublicKey is a credential's public key, as the core accepts it.
type PublicKey struct {
	// Algorithm is the JOSE algorithm of the assertions it signs: ES256 or
	// EdDSA.
	Algorithm string
	// JWK holds the members that its thumbprint hashes, and no other.
	JWK map[string]string
	// Thumbprint is its RFC 7638 JWK thumbprint, with SHA-256, in base64url
	// without padding: the kid of the assertions it signs.
	Thumbprint string
	// public is the key itself, which verifies the assertions.
	public any
}

// KeyInput is a public key as a client gives it: a JWK, or a PEM text, and
// never both.
type KeyInput struct {
	JWK map[string]any
	PEM *string
}

// maxPEM bounds a PEM text, as the public API does: a public key of the
// kinds accepted takes a few hundred bytes.
const maxPEM = 4096

// accepted ends every refusal of a kind of key.
const accepted = "the core accepts only an ES256 key on P-256 or an EdDSA key on Ed25519"

// privateMembers are the members of a JWK that only a private or a
// symmetric key holds (RFC 7518, section 6).
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// jwkMembers are the members that the core reads of a JWK of each key type
// that it accepts; any other member is refused.
var jwkMembers = map[string][]string{
	"EC":  {"kty", "crv", "x", "y", "alg", "use", "key_ops", "kid"},
	"OKP": {"kty", "crv", "x", "alg", "use", "key_ops", "kid"},
}

// keyKinds name, in a refusal, the key types and curves of the JOSE
// registries that the core does not accept.
var keyKinds = map[string]string{
	"RSA":       "an RSA key",
	"oct":       "a symmetric key",
	"P-384":     "an EC key on P-384",
	"P-521":     "an EC key on P-521",
	"secp256k1": "an EC key on secp256k1",
	"Ed448":     "an Ed448 key",
	"X25519":    "an X25519 key, which signs nothing",
	"X448":      "an X448 key, which signs nothing",
}

// parseKey reads the public key that in gives.
func parseKey(in KeyInput) (PublicKey, error) {
	switch {
	case in.JWK != nil && in.PEM != nil:
		return PublicKey{}, refuse(Invalid, "give the public key once: as jwk or as pem, not both")
	case in.JWK != nil:
		return parseJWK(in.JWK)
	case in.PEM != nil:
		return parsePEM(*in.PEM)
	default:
		return PublicKey{}, refuse(Invalid, "a public key is required, as jwk or as pem")
	}
}

// parseJWK reads a public key given as a JWK (RFC 7517).
func parseJWK(jwk map[string]any) (PublicKey, error) {
	for _, m := range privateMembers {
		if _, ok := jwk[m]; ok {
			if m == "k" {
				return PublicKey{}, refuse(Invalid, "a symmetric key (the JWK holds k): %s", accepted)
			}
			return PublicKey{}, refuse(Invalid,
				"a private key (the JWK holds %s): register its public half only, since White Tower never holds an agent's private key", m)
		}
	}
	kty, _ := jwk["kty"].(string)
	crv, _ := jwk["crv"].(string)
	want := map[string]string{"EC": "P-256", "OKP": "Ed25519"}[kty]
	switch {
	case kty == "":
		return PublicKey{}, refuse(Invalid, "the JWK has no kty: %s", accepted)
	case keyKinds[kty] != "":
		return PublicKey{}, refuse(Invalid, "%s: %s", keyKinds[kty], accepted)
	case want == "":
		return PublicKey{}, refuse(Invalid, "a JWK of a key type that the core does not know: %s", accepted)
	case crv != want && keyKinds[crv] != "":
		return PublicKey{}, refuse(Invalid, "%s: %s", keyKinds[crv], accepted)
	case crv != want:
		return PublicKey{}, refuse(Invalid, "a JWK of type %s on a curve that the core does not accept: %s", kty, accepted)
	}
	for name := range jwk {
		if !slices.Contains(jwkMembers[kty], name) {
			return PublicKey{}, refuse(Invalid, "the JWK holds members that a public key of type %s does not: it may hold only %s",
				kty, strings.Join(jwkMembers[kty], ", "))
		}
	}
	alg := map[string]string{"EC": "ES256", "OKP": "EdDSA"}[kty]
	if err := optionalMembers(jwk, alg); err != nil {
		return PublicKey{}, err
	}
	x, ok := coordinate(jwk, "x")
	if !ok {
		return PublicKey{}, refuse(Invalid, "the JWK's x is not 32 bytes in base64url without padding")
	}
	var key PublicKey
	var err error
	if kty == "OKP" {
		key, err = publicKey(ed25519.PublicKey(x))
	} else {
		y, ok := coordinate(jwk, "y")
		if !ok {
			return PublicKey{}, refuse(Invalid, "the JWK's y is not 32 bytes in base64url without padding")
		}
		ec, perr := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if perr != nil {
			return PublicKey{}, refuse(Invalid, "the JWK's x and y are not a point of P-256")
		}
		key, err = publicKey(ec)
	}
	if err != nil {
		return PublicKey{}, err
	}
	if kid, given := jwk["kid"]; given && kid != key.Thumbprint {
		return PublicKey{}, refuse(Invalid, "the JWK's kid must be its RFC 7638 thumbprint, or absent")
	}
	return key, nil
}

// optionalMembers checks what a JWK may say of its use: its algorithm, alg
// for its type; a signature as its use; and verification as its only
// operation.
func optionalMembers(jwk map[string]any, alg string) error {
	if v, given := jwk["alg"]; given && v != alg {
		return refuse(Invalid, "the JWK's alg must be %s for its key, or absent", alg)
	}
	if v, given := jwk["use"]; given && v != "sig" {
		return refuse(Invalid, "the JWK's use must be sig, or absent")
	}
	if v, given := jwk["key_ops"]; given {
		ops, _ := v.([]any)
		if len(ops) != 1 || ops[0] != "verify" {
			return refuse(Invalid, `the JWK's key_ops must be ["verify"], or absent`)
		}
	}
	return nil
}

// coordinate decodes a member of a JWK that holds 32 bytes in base64url
// without padding, as an Ed25519 key's x and a P-256 key's x and y do.
func coordinate(jwk map[string]any, name string) ([]byte, bool) {
	s, _ := jwk[name].(string)
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil && len(b) == 32
}

// parsePEM reads a public key given as one PEM block, BEGIN PUBLIC KEY, that
// holds a SubjectPublicKeyInfo (RFC 5280; RFC 8410 for Ed25519).
func parsePEM(text string) (PublicKey, error) {
	if len(text) > maxPEM {
		return PublicKey{}, refuse(Invalid, "the PEM text is longer than %d bytes: give one BEGIN PUBLIC KEY block", maxPEM)
	}
	trimmed := strings.TrimSpace(text)
	block, rest := pem.Decode([]byte(trimmed))
	switch {
	case block == nil || !strings.HasPrefix(trimmed, "-----BEGIN "):
		return PublicKey{}, refuse(Invalid, "not a PEM text: give one BEGIN PUBLIC KEY block, and nothing else")
	case strings.TrimSpace(string(rest)) != "":
		return PublicKey{}, refuse(Invalid, "the PEM text holds more than one block, or text after its block: give one BEGIN PUBLIC KEY block")
	case strings.Contains(block.Type, "PRIVATE KEY"):
		return PublicKey{}, refuse(Invalid,
			"a private key (a PEM PRIVATE KEY block): register its public half only, as BEGIN PUBLIC KEY, since White Tower never holds an agent's private key")
	case block.Type == "CERTIFICATE":
		return PublicKey{}, refuse(Invalid, "a certificate: register its public key, as BEGIN PUBLIC KEY")
	case block.Type == "RSA PUBLIC KEY":
		return PublicKey{}, refuse(Invalid, "%s: %s", keyKinds["RSA"], accepted)
	case block.Type != "PUBLIC KEY":
		return PublicKey{}, refuse(Invalid, "a PEM block that is not a public key: give one BEGIN PUBLIC KEY block")
	case len(block.Headers) > 0:
		return PublicKey{}, refuse(Invalid, "a PEM block with headers: give one BEGIN PUBLIC KEY block without them")
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return PublicKey{}, refuse(Invalid, "the PEM block does not hold a public key that the core can read: %s", accepted)
	}
	switch k := public.(type) {
	case ed25519.PublicKey:
		return publicKey(k)
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			name := "an EC key on another curve"
			if kind := keyKinds[k.Curve.Params().Name]; kind != "" {
				name = kind
			}
			return PublicKey{}, refuse(Invalid, "%s: %s", name, accepted)
		}
		return publicKey(k)
	case *rsa.PublicKey:
		return PublicKey{}, refuse(Invalid, "%s: %s", keyKinds["RSA"], accepted)
	case *ecdh.PublicKey:
		return PublicKey{}, refuse(Invalid, "%s: %s", keyKinds["X25519"], accepted)
	default:
		return PublicKey{}, refuse(Invalid, "a kind of key that the core does not accept: %s", accepted)
	}
}

// publicKey is a key of a kind accepted, with its JWK and its thumbprint.
func publicKey(public any) (PublicKey, error) {
	jwk, err := keys.PublicJWK(public)
	if err != nil {
		return PublicKey{}, refuse(Invalid, "a key that the core cannot read: %s", accepted)
	}
	thumbprint, err := keys.Thumbprint(public)
	if err != nil {
		return PublicKey{}, refuse(Invalid, "a key that the core cannot read: %s", accepted)
	}
	alg := "EdDSA"
	if jwk["kty"] == "EC" {
		alg = "ES256"
	}
	return PublicKey{Algorithm: alg, JWK: jwk, Thumbprint: thumbprint, public: public}, nil
}

// storedKey reads the public key of a credential, as the core stored it,
// and checks that it is the key whose thumbprint names the credential.
func storedKey(jwk []byte, thumbprint string) (any, error) {
	var members map[string]any
	if err := json.Unmarshal(jwk, &members); err != nil {
		return nil, fmt.Errorf("reading the credential's public key: %w", err)
	}
	key, err := parseJWK(members)
	if err != nil {
		return nil, fmt.Errorf("reading the credential's public key: %w", err)
	}
	if key.Thumbprint != thumbprint {
		return nil, errors.New("the credential's public key is not the key that its thumbprint names")
	}
	return key.public, nil
}
