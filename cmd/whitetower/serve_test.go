package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/J466Y/WhiteTower/internal/authn"
	"github.com/J466Y/WhiteTower/internal/platform/config"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
)

// syncBuffer collects the server's logs while it runs.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// records returns the JSON log records whose message is msg.
func (b *syncBuffer) records(t *testing.T, msg string) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for line := range strings.Lines(b.buf.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not a JSON line: %q", line)
		}
		if m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

// collector is a fake OTLP/HTTP receiver that keeps what it receives.
type collector struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	spans    []*tracepb.Span
}

func newCollector(t *testing.T) *collector {
	t.Helper()
	c := &collector{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.requests++
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			return
		}
		data, _ := io.ReadAll(zr)
		var td tracepb.TracesData
		if proto.Unmarshal(data, &td) == nil {
			for _, rs := range td.GetResourceSpans() {
				for _, ss := range rs.GetScopeSpans() {
					c.spans = append(c.spans, ss.GetSpans()...)
				}
			}
		}
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *collector) got() (int, []*tracepb.Span) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests, append([]*tracepb.Span(nil), c.spans...)
}

// serving is a `whitetower serve` started on free local ports.
type serving struct {
	console, machine, operations string
	logs                         *syncBuffer
	stop                         func() error
}

// startServe starts the server on a database with the binary's schema.
func startServe(t *testing.T, environ ...string) *serving {
	t.Helper()
	return startServeOn(t, dbtest.New(t), environ...)
}

// databaseEnv names the runtime role's connection to d, as the server reads it.
func databaseEnv(d *dbtest.Database) []string {
	return []string{"WT_DATABASE_URL=" + d.Config.URL, "WT_DATABASE_PASSWORD_FILE=" + d.Config.PasswordFile}
}

// auditEnv names the audit log's origin, and a checkpoint key of the test's
// own.
func auditEnv(t *testing.T) []string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit-checkpoint-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"WT_AUDIT_ORIGIN=whitetower.test/audit", "WT_AUDIT_CHECKPOINT_KEY_FILE=" + path}
}

// machineIdentityEnv names the issuer of the access tokens, the trust domain
// of their subjects, and a key directory of the test's own, which holds one
// key.
func machineIdentityEnv(t *testing.T) []string {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{
		"WT_MACHINE_IDENTITY_ISSUER=https://whitetower-machine.test", "WT_MACHINE_IDENTITY_TRUST_DOMAIN=whitetower.test",
		"WT_MACHINE_IDENTITY_TOKEN_KEY_DIR=" + dir,
	}
}

// migrationEnv names the migration role's connection to d, as whitetower
// migrate reads it.
func migrationEnv(d *dbtest.Database) []string {
	return []string{
		"WT_DATABASE_MIGRATION_URL=" + d.Config.Migration.URL,
		"WT_DATABASE_MIGRATION_PASSWORD_FILE=" + d.Config.Migration.PasswordFile,
	}
}

// startServeOn starts the server on the database d. Its listeners take port 0,
// so that each gets a free port in the same bind that takes it, and the
// server's logs say which. A port chosen before serve binds it could be taken
// in between: go test runs packages in parallel, and their test servers and
// containers bind ports too.
func startServeOn(t *testing.T, d *dbtest.Database, environ ...string) *serving {
	t.Helper()
	cfg, err := config.Load("", slices.Concat([]string{
		"WT_DEV_SELF_SIGNED_TLS=true",
		"WT_LISTENERS_CONSOLE_ADDRESS=127.0.0.1:0",
		"WT_LISTENERS_MACHINE_ADDRESS=127.0.0.1:0",
		"WT_LISTENERS_OPERATIONS_ADDRESS=127.0.0.1:0",
		"WT_SHUTDOWN_TIMEOUT=2s",
	}, databaseEnv(d), auditEnv(t), machineIdentityEnv(t), environ))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckServe(); err != nil {
		t.Fatal(err)
	}
	s := &serving{logs: &syncBuffer{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, s.logs) }()
	var once sync.Once
	var result error
	s.stop = func() error {
		once.Do(func() {
			cancel()
			result = <-done
		})
		return result
	}
	t.Cleanup(func() { _ = s.stop() })

	for deadline := time.Now().Add(10 * time.Second); ; {
		select {
		case err := <-done:
			done <- err // for stop
			t.Fatalf("serve returned %v; it logged:\n%s", err, s.logs)
		default:
		}
		if s.addresses(t) {
			if resp, err := http.Get(s.operations + "/healthz"); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return s
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not become healthy; it logged:\n%s", s.logs)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// addresses fills in the listeners' URLs once the server has logged where
// each of them listens, and reports whether they are known.
func (s *serving) addresses(t *testing.T) bool {
	t.Helper()
	if s.operations != "" {
		return true
	}
	addrs := map[string]string{}
	for _, r := range s.logs.records(t, "listening") {
		listener, _ := r["listener"].(string)
		addrs[listener], _ = r["addr"].(string)
	}
	if addrs["console"] == "" || addrs["machine"] == "" || addrs["operations"] == "" {
		return false
	}
	s.console, s.machine, s.operations = "https://"+addrs["console"], "https://"+addrs["machine"], "http://"+addrs["operations"]
	return true
}

// waitForTokenKeys waits until the machine listener serves its JWKS: the
// replica has read its token keys, and its module API, which answers
// UNAVAILABLE until then, verifies access tokens.
func (s *serving) waitForTokenKeys(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := insecure.Get(s.machine + "/.well-known/jwks.json")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the JWKS answered %s; the server logged:\n%s", resp.Status, s.logs)
		}
	}
}

// readiness returns the operations listener's answer to /readyz.
func (s *serving) readiness(t *testing.T) (int, string) {
	t.Helper()
	resp, err := http.Get(s.operations + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// insecure trusts the development certificate.
var insecure = &http.Client{
	Timeout:   10 * time.Second,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}

// get makes a GET request that must succeed, and returns the response's
// header and body.
func get(t *testing.T, url string, header http.Header) (http.Header, string) {
	t.Helper()
	return call(t, http.StatusOK, http.MethodGet, url, "", header)
}

// call makes a request that must get the status want, and returns the
// response's header and body.
func call(t *testing.T, want int, method, url, body string, header http.Header) (http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := insecure.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s: %s %s, want %d", method, url, resp.Status, data, want)
	}
	return resp.Header, string(data)
}

// With default settings, the server makes no outbound connection, even with
// the standard OpenTelemetry variables pointing somewhere (requirement
// NFR-14; plan P1-01 acceptance criteria).
func TestDefaultsMakeNoOutboundConnection(t *testing.T) {
	c := newCollector(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", c.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", c.URL+"/v1/traces")
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	s := startServe(t)

	get(t, s.console+"/api/v1/version", nil)
	// The module API refuses a token that the core did not issue, once the
	// replica has read its token keys.
	s.waitForTokenKeys(t)
	_, refused := call(t, http.StatusUnauthorized, http.MethodPost,
		s.machine+"/whitetower.module.v1alpha1.MetaService/GetServerInfo", "{}",
		http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer anything"}})
	if !strings.Contains(refused, `"code":"unauthenticated"`) {
		t.Errorf("module API answer %s", refused)
	}
	get(t, s.operations+"/readyz", nil)
	_, body := get(t, s.operations+"/metrics", nil)
	for _, want := range []string{
		"whitetower_build_info{",
		`whitetower_http_requests_total{code="200",listener="console",method="GET",route="/api/v1/version"} 1`,
		`whitetower_http_requests_total{code="401",listener="machine",method="POST",route="/whitetower.module.v1alpha1.MetaService/GetServerInfo"} 1`,
		`whitetower_rpc_server_handled_total{code="unauthenticated",procedure="/whitetower.module.v1alpha1.MetaService/GetServerInfo"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if err := s.stop(); err != nil {
		t.Fatalf("serve returned %v", err)
	}

	if requests, _ := c.got(); requests != 0 {
		t.Fatalf("%d requests left the server for the collector, want none", requests)
	}
	// One record for each of the test's requests, the wait for the token
	// keys aside.
	access := slices.DeleteFunc(s.logs.records(t, "request"), func(r map[string]any) bool {
		return r["path"] == "/.well-known/jwks.json"
	})
	if len(access) != 2 {
		t.Fatalf("%d access log records, want 2", len(access))
	}
	for _, r := range access {
		if r["request_id"] == nil || r["trace_id"] == nil {
			t.Errorf("access log without its IDs: %v", r)
		}
	}
}

// With OIDC off, the server has no token exchange: the operation answers
// not_found, and nothing panics. The server's wiring gives the API no
// exchanger, rather than a nil service that the API would call.
func TestWithoutOIDCTheTokenExchangeIsNotConfigured(t *testing.T) {
	s := startServe(t)
	_, body := call(t, http.StatusNotFound, http.MethodPost, s.console+"/api/v1/tokens/exchange",
		`{"idToken":"an ID token"}`, http.Header{"Content-Type": {"application/json"}})
	if !strings.Contains(body, `"code":"not_found"`) || !strings.Contains(body, `"detail":"token exchange is not configured"`) {
		t.Errorf("answer %s, want the exchange not found, as not configured", body)
	}
	if err := s.stop(); err != nil {
		t.Fatalf("serve returned %v", err)
	}
	if strings.Contains(s.logs.String(), "panic") {
		t.Errorf("the exchange panicked:\n%s", s.logs)
	}
}

// With SCIM off, nothing serves /scim/v2/: its paths answer as any unknown
// path does, and nothing panics. The server's wiring mounts no SCIM handler,
// rather than a nil service that the console would call.
func TestWithoutSCIMItsPathsAreUnknown(t *testing.T) {
	s := startServe(t)
	answer := func(path string, header http.Header) string {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, s.console+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range header {
			req.Header[k] = v
		}
		resp, err := insecure.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Status + " " + resp.Header.Get("Content-Type") + "\n" + string(body)
	}
	scim := answer("/scim/v2/Users", http.Header{"Authorization": {"Bearer a SCIM token"}})
	if unknown := answer("/nothing-here", nil); scim != unknown {
		t.Errorf("/scim/v2/Users answers\n%s\nand an unknown path\n%s", scim, unknown)
	}
	if err := s.stop(); err != nil {
		t.Fatalf("serve returned %v", err)
	}
	if strings.Contains(s.logs.String(), "panic") {
		t.Errorf("a SCIM path panicked:\n%s", s.logs)
	}
}

// Security test ST-14: with break-glass alone, without OIDC, a browser signs
// out before its session's hour ends. Through the server's wiring,
// /auth/logout ends the session only through a POST that carries the CSRF
// token that /me gives the console; a GET, and a POST without the token, sign
// nobody out
func TestWithBreakglassAloneABrowserSignsOut(t *testing.T) {
	credential, hash, err := authn.GenerateBreakglassCredential()
	if err != nil {
		t.Fatal(err)
	}
	hashFile := filepath.Join(t.TempDir(), "breakglass-hash")
	writeSecret(t, hashFile, hash+"\n")
	s := startServe(t, "WT_AUTH_BREAKGLASS_ENABLED=true", "WT_AUTH_BREAKGLASS_CREDENTIAL_HASH_FILE="+hashFile)

	header, _ := call(t, http.StatusOK, http.MethodPost, s.console+"/auth/breakglass",
		`{"credential":"`+credential+`"}`, http.Header{"Content-Type": {"application/json"}})
	var cookie string
	for _, c := range (&http.Response{Header: header}).Cookies() {
		if c.Name == authn.CookieName {
			cookie = c.Name + "=" + c.Value
		}
	}
	signedIn := http.Header{"Cookie": {cookie}}
	_, me := get(t, s.console+"/api/v1/me", signedIn)
	var principal struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.Unmarshal([]byte(me), &principal); err != nil || principal.CSRFToken == "" {
		t.Fatalf("/me with the break-glass session: %s, want its CSRF token", me)
	}

	if header, _ := call(t, http.StatusMethodNotAllowed, http.MethodGet, s.console+"/auth/logout", "", signedIn); header.Get("Allow") != http.MethodPost {
		t.Errorf("a GET: Allow %q, want POST", header.Get("Allow"))
	}
	call(t, http.StatusForbidden, http.MethodPost, s.console+"/auth/logout", "", signedIn)
	get(t, s.console+"/api/v1/me", signedIn)

	_, answer := call(t, http.StatusOK, http.MethodPost, s.console+"/auth/logout", "",
		http.Header{"Cookie": {cookie}, "X-Csrf-Token": {principal.CSRFToken}})
	if !strings.Contains(answer, `"redirect_url":"/"`) {
		t.Errorf("the sign-out answers %s, want the console's root", answer)
	}
	call(t, http.StatusUnauthorized, http.MethodGet, s.console+"/api/v1/me", "", signedIn)
}

// The criterion of plan P1-01, step 3, through the server binary's own wiring:
// the response, the access log and the exported span share their IDs.
func TestARequestIsFollowedThroughLogsAndExportedTraces(t *testing.T) {
	const callerTrace, callerSpan = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	c := newCollector(t)
	s := startServe(t, "WT_TRACING_OTLP_ENDPOINT="+c.URL)

	header, _ := get(t, s.console+"/api/v1/version",
		http.Header{"Traceparent": {"00-" + callerTrace + "-" + callerSpan + "-01"}})
	requestID := header.Get("X-Request-Id")
	if err := s.stop(); err != nil { // shutting down sends the last spans
		t.Fatalf("serve returned %v", err)
	}

	_, spans := c.got()
	var exported *tracepb.Span
	for _, span := range spans {
		if hex.EncodeToString(span.GetTraceId()) == callerTrace {
			exported = span
		}
	}
	if exported == nil {
		t.Fatalf("no span of the caller's trace among %d exported", len(spans))
	}
	if hex.EncodeToString(exported.GetParentSpanId()) != callerSpan || exported.GetName() != "GET /api/v1/version" {
		t.Errorf("span %q under %x", exported.GetName(), exported.GetParentSpanId())
	}
	var spanRequestID string
	for _, kv := range exported.GetAttributes() {
		if kv.GetKey() == "whitetower.request_id" {
			spanRequestID = kv.GetValue().GetStringValue()
		}
	}
	if spanRequestID != requestID {
		t.Errorf("span request ID %q, response %q", spanRequestID, requestID)
	}

	access := s.logs.records(t, "request")
	if len(access) != 1 {
		t.Fatalf("%d access log records, want 1", len(access))
	}
	for key, want := range map[string]string{
		"request_id": requestID,
		"trace_id":   callerTrace,
		"span_id":    hex.EncodeToString(exported.GetSpanId()),
	} {
		if access[0][key] != want {
			t.Errorf("access log %s = %v, want %s", key, access[0][key], want)
		}
	}
	if len(s.logs.records(t, "exporting traces")) != 1 {
		t.Error("the server did not log where it exports traces")
	}
}
