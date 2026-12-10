package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ES256 is an ECDSA key on P-256 that signs with SHA-256 (RFC 7518, section
// 3.4), as a JWK of type EC: the token key (ADR-0010).
type ES256 struct {
	private *ecdsa.PrivateKey
	jwk     map[string]string
}

var _ Signer = ES256{}

// newES256 returns the signer of a private key, which must be on P-256.
func newES256(private *ecdsa.PrivateKey) (ES256, error) {
	jwk, err := PublicJWK(&private.PublicKey)
	if err != nil {
		return ES256{}, err
	}
	return ES256{private: private, jwk: jwk}, nil
}

// ID implements Signer.
func (k ES256) ID() string { return thumbprint(k.jwk) }

// Algorithm implements Signer.
func (ES256) Algorithm() string { return "ES256" }

// PublicJWK implements Signer.
func (k ES256) PublicJWK() map[string]string { return maps.Clone(k.jwk) }

// Public implements Signer.
func (k ES256) Public() crypto.PublicKey { return &k.private.PublicKey }

// Sign implements Signer. It returns the signature as a JWS carries it (RFC
// 7518, section 3.4): r and s, 32 bytes each, rather than the ASN.1 form of
// crypto.Signer, so that a JWS library signs through it without ever holding
// the private key.
func (k ES256) Sign(message []byte) ([]byte, error) {
	if k.private == nil {
		return nil, errors.New("keys: no ES256 private key")
	}
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, k.private, digest[:])
	if err != nil {
		return nil, fmt.Errorf("keys: signing with ES256: %w", err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature, nil
}

// Bounds of a directory of keys (plan P1-05, decision 8): a rotation needs
// two or three keys, and a PEM file of a P-256 key takes about 250 bytes.
const (
	MaxDirFiles    = 10
	MaxKeyFileSize = 16 << 10
)

// DirKey is a key of a directory, with the name of the file that holds it.
type DirKey struct {
	File string
	Key  ES256
}

// ReadDir reads the ES256 private keys of a directory, such as a Kubernetes
// Secret mounted as one: each file whose name ends in .pem, and does not
// start with a dot, holds one key in PKCS #8, as openssl genpkey writes it.
// Files whose names start with a dot, such as Kubernetes' ..data, are
// skipped; a symbolic link is followed, as Kubernetes links each key to
// ..data, but only to a file inside the directory. It returns the keys by
// their IDs, and one error for each file it skipped; it fails when the
// directory cannot be read, or holds more than MaxDirFiles key files, which
// no rotation needs. No error repeats the content of a file.
func ReadDir(dir string) (map[string]DirKey, []error, error) {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the directory %s: %w", dir, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the directory %s: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if name := e.Name(); strings.HasSuffix(name, ".pem") && !strings.HasPrefix(name, ".") {
			names = append(names, name)
		}
	}
	if len(names) > MaxDirFiles {
		return nil, nil, fmt.Errorf("keys: the directory %s holds %d key files, more than the %d that a rotation needs",
			dir, len(names), MaxDirFiles)
	}
	found := map[string]DirKey{}
	var problems []error
	for _, name := range slices.Sorted(slices.Values(names)) {
		key, err := readKeyFile(root, name)
		if err != nil {
			problems = append(problems, fmt.Errorf("keys: %s: %w", name, err))
			continue
		}
		if other, ok := found[key.ID()]; ok {
			problems = append(problems, fmt.Errorf("keys: %s: the same key as %s", name, other.File))
			continue
		}
		found[key.ID()] = DirKey{File: name, Key: key}
	}
	return found, problems, nil
}

// readKeyFile reads the key of a file of the directory root. Its errors name
// what is wrong, never what the file holds.
func readKeyFile(root, name string) (ES256, error) {
	path, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if err != nil {
		return ES256{}, errors.New("cannot be resolved")
	}
	if rel, err := filepath.Rel(root, path); err != nil || !filepath.IsLocal(rel) {
		return ES256{}, errors.New("links outside the directory")
	}
	f, err := os.Open(path) //nolint:gosec // G304: a file of the directory that the operator names, checked above
	if err != nil {
		return ES256{}, errors.New("cannot be opened")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ES256{}, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxKeyFileSize+1))
	switch {
	case err != nil:
		return ES256{}, errors.New("cannot be read")
	case len(data) > MaxKeyFileSize:
		return ES256{}, fmt.Errorf("larger than %d bytes", MaxKeyFileSize)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) > 0 || strings.TrimSpace(string(rest)) != "" {
		return ES256{}, errors.New("not one PEM private key in PKCS #8 (BEGIN PRIVATE KEY)")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return ES256{}, errors.New("not a valid PKCS #8 private key")
	}
	private, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || private.Curve != elliptic.P256() {
		return ES256{}, errors.New("not an ECDSA private key on P-256")
	}
	return newES256(private)
}
