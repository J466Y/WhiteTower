package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// pemFile is the PEM text of a private key in PKCS #8.
func pemFile(t *testing.T, private any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func write(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// symlink makes a symbolic link, which Windows refuses without a privilege
// that a developer's machine may lack; CI runs on Linux.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skipf("this machine makes no symbolic link: %v", err)
	}
}

func TestAnES256SignatureVerifiesAsAJWSCarriesIt(t *testing.T) {
	dir := t.TempDir()
	private := newP256(t)
	write(t, dir, "token.pem", pemFile(t, private))
	found, problems, err := ReadDir(dir)
	if err != nil || len(problems) > 0 || len(found) != 1 {
		t.Fatalf("keys %v, problems %v, %v", found, problems, err)
	}
	thumbprint, err := Thumbprint(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := found[thumbprint]
	if !ok || k.File != "token.pem" || k.Key.ID() != thumbprint || k.Key.Algorithm() != "ES256" {
		t.Fatalf("the key is not found by its thumbprint: %v", found)
	}
	if jwk := k.Key.PublicJWK(); jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk["d"] != "" {
		t.Fatalf("JWK %v", jwk)
	}
	message := []byte("header.payload")
	signature, err := k.Key.Sign(message)
	if err != nil || len(signature) != 64 {
		t.Fatalf("signature of %d bytes, %v", len(signature), err)
	}
	digest := sha256.Sum256(message)
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	public, _ := k.Key.Public().(*ecdsa.PublicKey)
	if !ecdsa.Verify(public, digest[:], r, s) {
		t.Fatal("the signature does not verify as r and s")
	}
}

// What a directory of keys skips, and what it says of each file: never a
// line of what the file holds.
func TestADirectoryOfKeysSkipsWhatIsNotAKeyAndRepeatsNoContent(t *testing.T) {
	dir := t.TempDir()
	good := pemFile(t, newP256(t))
	sec1, err := x509.MarshalECPrivateKey(newP256(t))
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&newP256(t).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// Two directories, since one holds at most MaxDirFiles key files.
	other := t.TempDir()
	files := map[string][]byte{
		"good.pem":       good,
		"copy.pem":       good,
		".hidden.pem":    pemFile(t, newP256(t)),
		"notes.txt":      pemFile(t, newP256(t)),
		"sec1.pem":       pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}),
		"p384.pem":       pemFile(t, p384),
		"ed25519.pem":    pemFile(t, ed),
		"public.pem":     pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}),
		"trailing.pem":   append(pemFile(t, newP256(t)), []byte("secret-trailer\n")...),
		"two.pem":        append(pemFile(t, newP256(t)), pemFile(t, newP256(t))...),
		"headers.pem":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte("garbage")}),
		"garbage.pem":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-der-at-all")}),
		"huge.pem":       []byte(strings.Repeat("A", MaxKeyFileSize+1)),
		"plain-text.pem": []byte("password=hunter2\n"),
	}
	inOther := []string{"trailing.pem", "two.pem", "headers.pem", "garbage.pem", "huge.pem", "plain-text.pem"}
	for name, data := range files {
		if slices.Contains(inOther, name) {
			write(t, other, name, data)
		} else {
			write(t, dir, name, data)
		}
	}
	found, problems, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	otherFound, otherProblems, err := ReadDir(other)
	if err != nil || len(otherFound) != 0 {
		t.Fatalf("keys %v, %v", otherFound, err)
	}
	problems = append(problems, otherProblems...)
	if len(found) != 1 {
		t.Fatalf("%d keys, want 1: %v", len(found), found)
	}
	for _, k := range found {
		if k.File != "copy.pem" {
			t.Errorf("the key comes from %s, want copy.pem, the first of the two files that hold it", k.File)
		}
	}
	want := map[string]string{
		"good.pem":       "the same key as copy.pem",
		"sec1.pem":       "not one PEM private key in PKCS #8",
		"p384.pem":       "not an ECDSA private key on P-256",
		"ed25519.pem":    "not an ECDSA private key on P-256",
		"public.pem":     "not one PEM private key in PKCS #8",
		"trailing.pem":   "not one PEM private key in PKCS #8",
		"two.pem":        "not one PEM private key in PKCS #8",
		"headers.pem":    "not one PEM private key in PKCS #8",
		"garbage.pem":    "not a valid PKCS #8 private key",
		"huge.pem":       "larger than 16384 bytes",
		"plain-text.pem": "not one PEM private key in PKCS #8",
	}
	if len(problems) != len(want) {
		t.Errorf("%d problems, want %d: %v", len(problems), len(want), problems)
	}
	for _, p := range problems {
		name, _, _ := strings.Cut(strings.TrimPrefix(p.Error(), "keys: "), ":")
		if w, ok := want[name]; !ok || !strings.Contains(p.Error(), w) {
			t.Errorf("%v: want %q", p, w)
		}
		for line := range strings.Lines(string(files[name])) {
			if line = strings.TrimSpace(line); len(line) >= 8 && !strings.HasPrefix(line, "-----") && strings.Contains(p.Error(), line) {
				t.Errorf("%v repeats the file's content %q", p, line)
			}
		}
		for _, secret := range []string{"secret-trailer", "hunter2"} {
			if strings.Contains(p.Error(), secret) {
				t.Errorf("%v repeats the file's content %q", p, secret)
			}
		}
	}
}

func TestADirectoryOfMoreKeysThanARotationNeedsIsRefused(t *testing.T) {
	dir := t.TempDir()
	for i := range MaxDirFiles + 1 {
		write(t, dir, fmt.Sprintf("key-%02d.pem", i), pemFile(t, newP256(t)))
	}
	if _, _, err := ReadDir(dir); err == nil || !strings.Contains(err.Error(), "11 key files") {
		t.Fatalf("got %v", err)
	}
	if _, _, err := ReadDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing directory was read")
	}
}

// A Kubernetes Secret mounted as a directory: each key is a link to ..data,
// itself a link to a hidden directory that holds the files.
func TestADirectoryOfKeysFollowsKubernetesLinksAndNoOther(t *testing.T) {
	dir := t.TempDir()
	version := filepath.Join(dir, "..2026_12_10_09_00_00.000000001")
	if err := os.Mkdir(version, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, version, "token.pem", pemFile(t, newP256(t)))
	symlink(t, filepath.Base(version), filepath.Join(dir, "..data"))
	symlink(t, filepath.Join("..data", "token.pem"), filepath.Join(dir, "token.pem"))
	outside := t.TempDir()
	write(t, outside, "elsewhere.pem", pemFile(t, newP256(t)))
	symlink(t, filepath.Join(outside, "elsewhere.pem"), filepath.Join(dir, "elsewhere.pem"))

	found, problems, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 {
		t.Fatalf("%d keys, want the one that ..data holds: %v", len(found), found)
	}
	for _, k := range found {
		if k.File != "token.pem" {
			t.Errorf("the key comes from %s", k.File)
		}
	}
	if len(problems) != 1 || !strings.Contains(problems[0].Error(), "elsewhere.pem: links outside the directory") {
		t.Fatalf("problems %v", problems)
	}
}
