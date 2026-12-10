// Package keys holds the core's signing keys (plan P1-05, step 1; ADR-0006):
// one per purpose, of the token, bundle and checkpoint keys of the
// architecture. A key's private half is read from a file, a Kubernetes
// Secret mounted as one, and never enters the database, which keeps only
// public halves, as JWKs.
//
// Ed25519 keys serve the audit log's checkpoints, and ES256 keys the access
// tokens, read from a directory that may hold several of them during a
// rotation; their rotation state is the identity domain's (plan P1-05). The
// JWKs and thumbprints of public keys serve the core's own keys and the
// credentials that agents and modules register alike.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// Signer signs with the private key of one purpose.
type Signer interface {
	// ID is the key's RFC 7638 JWK thumbprint.
	ID() string
	// Algorithm is the key's JOSE algorithm.
	Algorithm() string
	// PublicJWK is the key's public half, as a JWK.
	PublicJWK() map[string]string
	// Public is the key's public half.
	Public() crypto.PublicKey
	// Sign signs message.
	Sign(message []byte) ([]byte, error)
}

// Ed25519 is an Ed25519 key (RFC 8032), as a JWK of type OKP (RFC 8037).
type Ed25519 struct {
	private ed25519.PrivateKey
}

var _ Signer = Ed25519{}

// NewEd25519 returns the signer of an Ed25519 private key.
func NewEd25519(private ed25519.PrivateKey) Ed25519 { return Ed25519{private: private} }

// LoadEd25519 reads an Ed25519 private key from a PEM file in PKCS #8, as
// `openssl genpkey -algorithm ed25519` writes it.
func LoadEd25519(path string) (Ed25519, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return Ed25519{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return Ed25519{}, fmt.Errorf("%s: not a PEM private key in PKCS #8 (BEGIN PRIVATE KEY)", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Ed25519{}, fmt.Errorf("%s: %w", path, err)
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return Ed25519{}, fmt.Errorf("%s: a %T, not an Ed25519 private key", path, key)
	}
	return Ed25519{private: private}, nil
}

// ID implements Signer.
func (k Ed25519) ID() string { return thumbprint(k.PublicJWK()) }

// Algorithm implements Signer.
func (Ed25519) Algorithm() string { return "EdDSA" }

// PublicJWK implements Signer.
func (k Ed25519) PublicJWK() map[string]string { return okp(k.PublicKey()) }

// Public implements Signer.
func (k Ed25519) Public() crypto.PublicKey { return k.PublicKey() }

// PublicKey returns the key's public half.
func (k Ed25519) PublicKey() ed25519.PublicKey {
	public, _ := k.private.Public().(ed25519.PublicKey)
	return public
}

// Sign implements Signer.
func (k Ed25519) Sign(message []byte) ([]byte, error) {
	if len(k.private) != ed25519.PrivateKeySize {
		return nil, errors.New("keys: no Ed25519 private key")
	}
	return ed25519.Sign(k.private, message), nil
}

// PublicJWK returns a public key as a JWK with the members that its RFC 7638
// thumbprint hashes, and no other: an Ed25519 key as an OKP key (RFC 8037,
// section 2), and an ECDSA key on P-256 as an EC key whose coordinates take
// 32 bytes each (RFC 7518, section 6.2.1). The core signs and verifies with
// no other kind of key, so any other is refused.
func PublicJWK(public crypto.PublicKey) (map[string]string, error) {
	switch k := public.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("keys: an Ed25519 public key of the wrong size")
		}
		return okp(k), nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("keys: an ECDSA key on a curve other than P-256")
		}
		point, err := k.Bytes()
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		// An uncompressed point: 0x04, then x and y, 32 bytes each.
		return map[string]string{
			"kty": "EC", "crv": "P-256",
			"x": base64.RawURLEncoding.EncodeToString(point[1:33]),
			"y": base64.RawURLEncoding.EncodeToString(point[33:]),
		}, nil
	default:
		return nil, fmt.Errorf("keys: a %T, not an Ed25519 key nor an ECDSA key on P-256", public)
	}
}

// Thumbprint returns the RFC 7638 JWK thumbprint of a public key that
// PublicJWK accepts, with SHA-256, in base64url without padding.
func Thumbprint(public crypto.PublicKey) (string, error) {
	jwk, err := PublicJWK(public)
	if err != nil {
		return "", err
	}
	return thumbprint(jwk), nil
}

// okp is an Ed25519 public key as an OKP JWK.
func okp(public ed25519.PublicKey) map[string]string {
	return map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(public)}
}

// thumbprint is the thumbprint of a JWK that PublicJWK returns: the SHA-256
// of its members, which are those that RFC 7638 hashes, sorted and written
// without spaces (section 3.2). Their values are base64url and names of
// curves and key types, which JSON writes as they are.
func thumbprint(jwk map[string]string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, name := range slices.Sorted(maps.Keys(jwk)) {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + name + `":"` + jwk[name] + `"`)
	}
	b.WriteByte('}')
	sum := sha256.Sum256([]byte(b.String()))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
