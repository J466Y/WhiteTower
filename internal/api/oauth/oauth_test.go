package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/api/oauth"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/metrics"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// writeKey writes a new ES256 key into dir.
func writeKey(t *testing.T, dir, name string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// keySet returns a replica's token keys, with one active key, on a database
// of their own, once it has read them.
func keySet(t *testing.T) *agentid.KeySet {
	t.Helper()
	database := dbtest.New(t)
	pool := database.Open(t)
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	clk := clocktest.New(time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC))
	logger := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	writeKey(t, dir, "token.pem")
	held, _, err := keys.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	tokens := agentid.NewTokenKeys(agentid.TokenKeysOptions{
		DB: pool, Clock: clk, Writer: audit.NewWriter(eventCatalog, clk), Bus: notify.NewMemory(), Logger: logger,
	})
	if err := tokens.Rotate(t.Context(), held); err != nil {
		t.Fatal(err)
	}
	set := agentid.NewKeySet(agentid.KeySetOptions{
		DB: pool, Clock: clk, Dir: dir, Logger: logger, Metrics: metrics.NewTokenKeys(prometheus.NewRegistry()),
	})
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { set.Run(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := set.Signer(); err == nil {
			return set
		} else if time.Now().After(deadline) {
			t.Fatalf("the key set never read its keys: %v", err)
		}
	}
}

// sign returns a compact JWS of payload signed by signer.
func sign(t *testing.T, signer keys.Signer, payload string) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": signer.Algorithm(), "kid": signer.ID(), "typ": "at+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))
	signature, err := signer.Sign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// get fetches a URL.
func get(t *testing.T, url string, header ...string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{status: resp.StatusCode, header: resp.Header, body: body}
}

// answer is a response, with its body read.
type answer struct {
	status int
	header http.Header
	body   []byte
}

// Plan P1-05, step 2: a standard OAuth client configures itself from the
// metadata, and verifies with the JWKS it names an access token that the
// active key signed.
func TestAStandardClientConfiguresItselfAndVerifiesAToken(t *testing.T) {
	set := keySet(t)
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer srv.Close()
	handler = oauth.Handler(srv.URL, set, http.NotFoundHandler())

	meta := get(t, srv.URL+oauth.MetadataPath)
	if meta.status != http.StatusOK || meta.header.Get("Content-Type") != "application/json" ||
		meta.header.Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("metadata: %d %v", meta.status, meta.header)
	}
	var config oidc.ProviderConfig
	if err := json.Unmarshal(meta.body, &config); err != nil {
		t.Fatal(err)
	}
	if config.IssuerURL != srv.URL || config.TokenURL != srv.URL+"/oauth2/token" || config.JWKSURL != srv.URL+"/.well-known/jwks.json" {
		t.Errorf("metadata %+v", config)
	}
	var members map[string]any
	if err := json.Unmarshal(meta.body, &members); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]any{
		"grant_types_supported":                            {"client_credentials"},
		"token_endpoint_auth_methods_supported":            {"private_key_jwt"},
		"token_endpoint_auth_signing_alg_values_supported": {"ES256", "EdDSA"},
		"response_types_supported":                         {},
	} {
		if got, ok := members[name].([]any); !ok || !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", name, members[name], want)
		}
	}

	signer, err := set.Signer()
	if err != nil {
		t.Fatal(err)
	}
	verifier := oidc.NewRemoteKeySet(t.Context(), config.JWKSURL)
	payload := `{"iss":"` + srv.URL + `","sub":"agent"}`
	got, err := verifier.VerifySignature(t.Context(), sign(t, signer, payload))
	if err != nil || string(got) != payload {
		t.Fatalf("verifying a token of the active key: %q, %v", got, err)
	}

	// A token of a key outside the set does not verify.
	other := t.TempDir()
	writeKey(t, other, "other.pem")
	held, _, err := keys.ReadDir(other)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range held {
		if _, err := verifier.VerifySignature(t.Context(), sign(t, k.Key, payload)); err == nil {
			t.Error("a token of a key outside the set verified")
		}
	}
}

// fakeKeys serves a fixed JWKS, or an error.
type fakeKeys struct {
	doc agentid.JWKS
	err error
}

func (f fakeKeys) JWKS() (agentid.JWKS, error) { return f.doc, f.err }

// A verifier may keep the JWKS for five minutes, and asks again with its
// ETag, by weak comparison.
func TestTheJWKSIsKeptForFiveMinutesAndRevalidated(t *testing.T) {
	doc := agentid.JWKS{Body: []byte(`{"keys":[]}`), ETag: `"abc"`}
	for _, h := range []http.Handler{oauth.Handler("https://whitetower-machine.example.org", fakeKeys{doc: doc}, http.NotFoundHandler()), oauth.JWKSHandler(fakeKeys{doc: doc})} {
		srv := httptest.NewServer(h)
		if a := get(t, srv.URL+oauth.JWKSPath); a.status != http.StatusOK || string(a.body) != `{"keys":[]}` ||
			a.header.Get("Content-Type") != "application/jwk-set+json" ||
			a.header.Get("Cache-Control") != "public, max-age=300" || a.header.Get("ETag") != `"abc"` {
			t.Errorf("JWKS: %d %v %s", a.status, a.header, a.body)
		}
		for _, tt := range []struct {
			ifNoneMatch string
			want        int
		}{
			{`"abc"`, http.StatusNotModified},
			{`W/"abc"`, http.StatusNotModified},
			{`"old", "abc"`, http.StatusNotModified},
			{`*`, http.StatusNotModified},
			{`"old"`, http.StatusOK},
			{`abc`, http.StatusOK},
		} {
			a := get(t, srv.URL+oauth.JWKSPath, "If-None-Match", tt.ifNoneMatch)
			if a.status != tt.want || (tt.want == http.StatusNotModified && len(a.body) > 0) {
				t.Errorf("If-None-Match %s: %d with %d bytes, want %d", tt.ifNoneMatch, a.status, len(a.body), tt.want)
			}
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+oauth.JWKSPath, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST: %d, want 405", resp.StatusCode)
		}
		srv.Close()
	}
}

// Plan P1-05, decision 2: while a replica cannot answer for its keys, its
// JWKS answers 503, which no cache keeps, so that a verifier keeps the keys
// it has rather than replace them with an incomplete set.
func TestAJWKSThatIsUnavailableIsNeverKept(t *testing.T) {
	srv := httptest.NewServer(oauth.JWKSHandler(fakeKeys{err: errors.New("stale")}))
	defer srv.Close()
	a := get(t, srv.URL+oauth.JWKSPath, "If-None-Match", "*")
	if a.status != http.StatusServiceUnavailable || a.header.Get("Cache-Control") != "no-store" ||
		a.header.Get("Retry-After") != "10" || a.header.Get("ETag") != "" || strings.Contains(string(a.body), "stale") {
		t.Errorf("JWKS: %d %v %q", a.status, a.header, a.body)
	}
}
