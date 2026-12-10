package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// Plan P1-05, steps 1 and 2: the server publishes the key of its directory,
// and makes it active, with no one's help; both listeners serve its JWKS,
// and the machine listener the metadata of its issuer.
func TestTheServerPublishesItsTokenKey(t *testing.T) {
	s := startServe(t)
	var body string
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		resp, err := insecure.Get(s.machine + "/.well-known/jwks.json")
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && strings.Contains(b.String(), `"kid"`) {
			body = b.String()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the JWKS never held the key: %s %s; the server logged:\n%s", resp.Status, b.String(), s.logs)
		}
	}
	if _, console := get(t, s.console+"/.well-known/jwks.json", nil); console != body {
		t.Errorf("the console's JWKS %s, the machine listener's %s", console, body)
	}
	_, metadata := get(t, s.machine+"/.well-known/oauth-authorization-server", nil)
	var m struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal([]byte(metadata), &m); err != nil {
		t.Fatal(err)
	}
	if m.Issuer != "https://whitetower-machine.test" || m.JWKSURI != "https://whitetower-machine.test/.well-known/jwks.json" {
		t.Errorf("metadata %s", metadata)
	}
	_, scraped := get(t, s.operations+"/metrics", nil)
	for _, want := range []string{
		`whitetower_token_keys_published 1`,
		`whitetower_token_signing_unavailable{reason="no_active_key"} 0`,
		`whitetower_token_signing_unavailable{reason="private_key_missing"} 0`,
		`whitetower_token_signing_unavailable{reason="stale"} 0`,
	} {
		if !strings.Contains(scraped, want) {
			t.Errorf("the metrics lack %s", want)
		}
	}
}

// keyFile writes to dir/name the first new key whose ID accept takes, and
// returns its ID.
func keyFile(t *testing.T, dir, name string, accept func(kid string) bool) string {
	t.Helper()
	for {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		kid, err := keys.Thumbprint(&private.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if !accept(kid) {
			continue
		}
		der, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return kid
	}
}

// Plan P1-05, decisions 5 and 6: whitetower keys lists the token keys, with
// the files of this host that hold them, and withdraws one with a reason,
// with an explicit choice for the active key, which the audit log records
// with the host's name. Both need the database and the key directory only.
func TestTheKeysCommandsListAndWithdrawTokenKeys(t *testing.T) {
	d := dbtest.New(t)
	// The active key's ID starts with a dash, as one in 64 does, which the
	// command takes only after --.
	dir := t.TempDir()
	kids := map[string]string{
		"a.pem": keyFile(t, dir, "a.pem", func(kid string) bool { return strings.HasPrefix(kid, "-") }),
		"b.pem": keyFile(t, dir, "b.pem", func(string) bool { return true }),
	}
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	held, _, err := keys.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	pool := d.Open(t)
	tokens := agentid.NewTokenKeys(agentid.TokenKeysOptions{
		DB: pool, Clock: clock.System, Writer: audit.NewWriter(eventCatalog, clock.System), Bus: notify.NewMemory(),
		Logger: slog.New(slog.DiscardHandler),
	})
	// a.pem's key is published first, and made active; b.pem's next.
	active, next := kids["a.pem"], kids["b.pem"]
	activeFile, nextFile := "a.pem", "b.pem"
	for _, turn := range []map[string]keys.DirKey{{active: held[active]}, held} {
		if err := tokens.Rotate(context.Background(), turn); err != nil {
			t.Fatal(err)
		}
	}
	env := append(databaseEnv(d), "WT_MACHINE_IDENTITY_TOKEN_KEY_DIR="+dir)
	keysCommand := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"keys"}, args...), env, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	row := func(listing, kid string) []string {
		for line := range strings.Lines(listing) {
			if fields := strings.Fields(line); len(fields) > 0 && fields[0] == kid {
				return fields
			}
		}
		t.Fatalf("the list has no key %s:\n%s", kid, listing)
		return nil
	}

	code, listing, stderr := keysCommand("list")
	if code != 0 {
		t.Fatalf("keys list: exit code %d, stderr %q", code, stderr)
	}
	if r := row(listing, active); r[1] != "active" || r[len(r)-1] != activeFile {
		t.Errorf("the active key: %v", r)
	}
	if r := row(listing, next); r[1] != "next" || r[len(r)-1] != nextFile {
		t.Errorf("the next key: %v", r)
	}

	// So the key comes after --, and the key promoted after --promote=, as
	// the command's help says.
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"withdraw", "--", active}, `required flag(s) "reason" not set`},
		{[]string{"withdraw", "--reason", "rotated", "--", active}, "refused: the reason"},
		{[]string{"withdraw", "--reason", "compromised", "--", active}, "refused: the key " + active + " is active: name the next key"},
		{[]string{"withdraw", "--reason", "compromised", "--no-replacement", "--", active}, "the next keys are " + next},
	} {
		if code, _, stderr := keysCommand(tt.args...); code == 0 || !strings.Contains(stderr, tt.want) {
			t.Errorf("%v: exit code %d, stderr %q, want it to say %q", tt.args, code, stderr, tt.want)
		}
	}

	code, out, stderr := keysCommand("withdraw", "--reason", "compromised", "--promote="+next, "--", active)
	if code != 0 || !strings.Contains(out, "Withdrew the key "+active+" (compromised).") || !strings.Contains(out, "The key "+next+" is active in its place.") {
		t.Fatalf("keys withdraw: exit code %d, stdout %q, stderr %q", code, out, stderr)
	}
	_, listing, _ = keysCommand("list")
	if r := row(listing, active); r[1] != "withdrawn" || !slices.Contains(r, "compromised") {
		t.Errorf("the withdrawn key: %v", r)
	}
	if r := row(listing, next); r[1] != "active" {
		t.Errorf("the promoted key: %v", r)
	}

	host, _ := os.Hostname()
	var canonical []byte
	if err := pool.QueryRow(context.Background(), `SELECT canonical FROM whitetower.audit_events
		WHERE type = 'whitetower.signing_key.withdrawn.v1'`).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(canonical, &event); err != nil {
		t.Fatal(err)
	}
	if data := event.Data; data["key_id"] != active || data["host"] != host || data["promoted"] != next || data["reason"] != "compromised" {
		t.Errorf("the withdrawal's event: %v", data)
	}
}
