package agentid_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// keysFixture is the token keys on a database of their own, with a key
// directory, on a fake clock a week before the tests were written, so that a
// time that PostgreSQL set would differ from every time the tests expect.
type keysFixture struct {
	database  *dbtest.Database
	pool      *db.DB
	clk       *clocktest.Fake
	writer    *audit.Writer
	bus       *notify.Memory
	announced chan string
	tokens    *agentid.TokenKeys
	dir       string
}

func setupKeys(t *testing.T) *keysFixture {
	t.Helper()
	database := dbtest.New(t)
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	f := &keysFixture{
		database: database, pool: database.Open(t), clk: clocktest.New(epoch), bus: notify.NewMemory(),
		announced: make(chan string, 16), dir: t.TempDir(),
	}
	f.writer = audit.NewWriter(eventCatalog, f.clk)
	f.tokens = f.tokenKeys(f.clk)
	cancel, err := f.bus.Subscribe("signing_keys", announcements(f.announced))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	return f
}

// tokenKeys returns the rotation state on the fixture's database, as a
// replica whose clock is clk sees it.
func (f *keysFixture) tokenKeys(clk *clocktest.Fake) *agentid.TokenKeys {
	return agentid.NewTokenKeys(agentid.TokenKeysOptions{
		DB: f.pool, Clock: clk, Writer: f.writer, Bus: f.bus, Logger: slog.New(slog.DiscardHandler),
	})
}

// announcements passes on the payload of each notification.
type announcements chan string

func (a announcements) Receive(payload string) { a <- payload }
func (a announcements) Resync()                {}

// awaitAnnouncement waits for a change of the keys to be announced.
func (f *keysFixture) awaitAnnouncement(t *testing.T) {
	t.Helper()
	select {
	case payload := <-f.announced:
		if payload != "token" {
			t.Errorf("announced %q, want token", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no change of the keys was announced")
	}
}

// noAnnouncement fails the test if a change of the keys was announced.
func (f *keysFixture) noAnnouncement(t *testing.T) {
	t.Helper()
	select {
	case <-f.announced:
		t.Error("a change was announced, and nothing changed")
	case <-time.After(50 * time.Millisecond):
	}
}

// addKeyFile writes a new key into the directory, and returns its ID.
func (f *keysFixture) addKeyFile(t *testing.T, name string) string {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, name), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	kid, err := keys.Thumbprint(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return kid
}

// removeKeyFile removes a key from the directory.
func (f *keysFixture) removeKeyFile(t *testing.T, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(f.dir, name)); err != nil {
		t.Fatal(err)
	}
}

// held reads the directory, as the replica's set does.
func (f *keysFixture) held(t *testing.T) map[string]keys.DirKey {
	t.Helper()
	held, problems, err := keys.ReadDir(f.dir)
	if err != nil || len(problems) > 0 {
		t.Fatalf("reading the key directory: %v, %v", problems, err)
	}
	return held
}

// rotate runs the rotation with the keys of the directory.
func (f *keysFixture) rotate(t *testing.T) {
	t.Helper()
	if err := f.tokens.Rotate(context.Background(), f.held(t)); err != nil {
		t.Fatal(err)
	}
}

// keyRow is a token key as the database holds it.
type keyRow struct {
	status                                 string
	created, activated, retired, withdrawn *time.Time
	reason                                 *string
}

// key reads a key's row.
func (f *keysFixture) key(t *testing.T, kid string) keyRow {
	t.Helper()
	var r keyRow
	var created time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT status, created_at, activated_at, retired_at, withdrawn_at, withdrawal_reason
		FROM whitetower.signing_keys WHERE key_id = $1`, kid).Scan(&r.status, &created, &r.activated, &r.retired, &r.withdrawn, &r.reason); err != nil {
		t.Fatalf("reading the key %s: %v", kid, err)
	}
	r.created = &created
	return r
}

// statuses returns the status of each key given.
func (f *keysFixture) statuses(t *testing.T, kids ...string) []string {
	t.Helper()
	var got []string
	for _, kid := range kids {
		got = append(got, f.key(t, kid).status)
	}
	return got
}

// keyEvent is an event of the token keys, as the audit log stores it.
type keyEvent struct {
	Type    string            `json:"type"`
	Subject string            `json:"subject"`
	Data    map[string]string `json:"data"`
}

// keyEvents returns the events of the token keys, oldest first.
func (f *keysFixture) keyEvents(t *testing.T) []keyEvent {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT canonical FROM whitetower.audit_events
		WHERE type LIKE 'whitetower.signing_key.%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []keyEvent
	for rows.Next() {
		var raw []byte
		var e keyEvent
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		found = append(found, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

// summary is an event in a line: its change and what its data names.
func (e keyEvent) summary() string {
	parts := []string{strings.TrimSuffix(strings.TrimPrefix(e.Type, "whitetower.signing_key."), ".v1")}
	for _, member := range []string{"change", "key_id", "cause", "replaces", "replaced_by", "previous_status", "reason", "host", "promoted"} {
		if v, ok := e.Data[member]; ok {
			parts = append(parts, member+"="+v)
		}
	}
	return strings.Join(parts, " ")
}

// expectEvents checks the events recorded since the first skip ones.
func (f *keysFixture) expectEvents(t *testing.T, skip int, want ...string) {
	t.Helper()
	all := f.keyEvents(t)
	var got []string
	for _, e := range all[min(skip, len(all)):] {
		if e.Subject != "" || e.Data["purpose"] != "token" {
			t.Errorf("event %s: subject %q, purpose %q", e.summary(), e.Subject, e.Data["purpose"])
		}
		got = append(got, e.summary())
	}
	if !slices.Equal(got, want) {
		t.Errorf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// equalTime fails the test unless a stored time is the one given.
func equalTime(t *testing.T, name string, got *time.Time, want time.Time) {
	t.Helper()
	if got == nil || !got.Equal(want) {
		t.Errorf("%s: %v, want %v", name, got, want)
	}
}

// The first key of a deployment is published and made active at once, at
// the time of the application's clock, never of PostgreSQL's: the clock of
// the tests is a week behind it.
func TestTheFirstKeyIsPublishedAndActivatedAtOnce(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	f.awaitAnnouncement(t)
	row := f.key(t, a)
	if row.status != "active" {
		t.Fatalf("status %s, want active", row.status)
	}
	equalTime(t, "created_at", row.created, epoch)
	equalTime(t, "activated_at", row.activated, epoch)
	f.expectEvents(t, 0,
		"changed change=published key_id="+a,
		"changed change=activated key_id="+a+" cause=no_active_key")

	// Nothing to change: no event, and no announcement.
	f.clk.Advance(time.Hour)
	f.rotate(t)
	f.noAnnouncement(t)
	f.expectEvents(t, 2)
}

// The promotion delay waits for a key added to a Secret to reach every pod.
// That wait is no shorter than the time a replica keeps answering after its
// last read of the database, so it covers a replica that reads it late too.
func TestThePromotionDelayCoversALateReadOfTheDatabase(t *testing.T) {
	if agentid.SecretPropagation < agentid.StaleAfter {
		t.Errorf("a Secret's propagation, %v, is shorter than a replica's stale delay, %v", agentid.SecretPropagation, agentid.StaleAfter)
	}
	if agentid.PromotionDelay < agentid.SecretPropagation+agentid.JWKSMaxAge {
		t.Errorf("the promotion delay, %v, ends before a verifier's cache of a late JWKS", agentid.PromotionDelay)
	}
}

// A key added to the directory is published as next, and replaces the
// active key once it has been published for long enough that every
// verifier has it. The key it replaces is retired at the same time.
func TestANextKeyReplacesTheActiveOneOncePublishedLongEnough(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	f.clk.Advance(24 * time.Hour)
	b := f.addKeyFile(t, "b.pem")
	published := f.clk.Now()
	f.rotate(t)
	if got := f.statuses(t, a, b); !slices.Equal(got, []string{"active", "next"}) {
		t.Fatalf("statuses %v, want active and next", got)
	}
	equalTime(t, "created_at", f.key(t, b).created, published)

	f.clk.Advance(agentid.PromotionDelay - time.Second)
	f.rotate(t)
	if got := f.statuses(t, a, b); !slices.Equal(got, []string{"active", "next"}) {
		t.Fatalf("statuses %v a second before the promotion, want active and next", got)
	}
	f.clk.Advance(time.Second)
	f.rotate(t)
	if got := f.statuses(t, a, b); !slices.Equal(got, []string{"retired", "active"}) {
		t.Fatalf("statuses %v, want retired and active", got)
	}
	equalTime(t, "activated_at", f.key(t, b).activated, published.Add(agentid.PromotionDelay))
	equalTime(t, "retired_at", f.key(t, a).retired, published.Add(agentid.PromotionDelay))
	f.expectEvents(t, 2,
		"changed change=published key_id="+b,
		"changed change=retired key_id="+a+" replaced_by="+b,
		"changed change=activated key_id="+b+" cause=scheduled replaces="+a)
}

// The newest next key is promoted; the next keys older than it, which it
// supersedes, are retired with the active key, and a newer one stays next.
func TestTheNewestNextKeySupersedesTheOlderOnes(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	b := f.addKeyFile(t, "b.pem")
	f.clk.Advance(time.Minute)
	f.rotate(t)
	c := f.addKeyFile(t, "c.pem")
	f.clk.Advance(time.Minute)
	f.rotate(t)
	f.clk.Advance(agentid.PromotionDelay)
	d := f.addKeyFile(t, "d.pem")
	f.rotate(t)
	if got := f.statuses(t, a, b, c, d); !slices.Equal(got, []string{"retired", "retired", "active", "next"}) {
		t.Fatalf("statuses %v, want b superseded by c, and d next", got)
	}
	f.expectEvents(t, 4,
		"changed change=published key_id="+d,
		"changed change=retired key_id="+a+" replaced_by="+c,
		"changed change=activated key_id="+c+" cause=scheduled replaces="+a,
		"changed change=retired key_id="+b+" replaced_by="+c)
}

// Keys that one turn publishes share their creation. The one promoted, the
// greater ID by the rotation or the one that a withdrawal names, supersedes
// the others, so that no later turn promotes one of them in its place.
func TestKeysPublishedTogetherAreSupersededByTheOnePromoted(t *testing.T) {
	f := setupKeys(t)
	a, b := f.addKeyFile(t, "a.pem"), f.addKeyFile(t, "b.pem")
	f.rotate(t)
	lesser, greater := min(a, b), max(a, b)
	if got := f.statuses(t, greater, lesser); !slices.Equal(got, []string{"active", "retired"}) {
		t.Fatalf("statuses %v, want the greater key ID active and the other superseded", got)
	}
	f.expectEvents(t, 0,
		"changed change=published key_id="+lesser,
		"changed change=published key_id="+greater,
		"changed change=activated key_id="+greater+" cause=no_active_key",
		"changed change=retired key_id="+lesser+" replaced_by="+greater)
	f.clk.Advance(agentid.PromotionDelay)
	f.rotate(t)
	f.expectEvents(t, 4)

	c, d := f.addKeyFile(t, "c.pem"), f.addKeyFile(t, "d.pem")
	f.rotate(t)
	named, other := min(c, d), max(c, d)
	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{
		KeyID: greater, Reason: "compromised", Host: "core-0", Promote: named, Held: f.held(t),
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.statuses(t, named, other); !slices.Equal(got, []string{"active", "retired"}) {
		t.Fatalf("statuses %v, want the key named active and the other superseded", got)
	}
	f.expectEvents(t, 6,
		"withdrawn key_id="+greater+" previous_status=active reason=compromised host=core-0 promoted="+named,
		"changed change=activated key_id="+named+" cause=withdrawal replaces="+greater,
		"changed change=retired key_id="+other+" replaced_by="+named)
	f.clk.Advance(agentid.PromotionDelay)
	f.rotate(t)
	f.expectEvents(t, 9)
}

// Plan P1-05, decision 2: whoever can write the database, and holds no key
// file, makes no key active, and a key that the database knows already is
// never published again, whatever its status.
func TestOnlyAKeyWhoseFileTheLeaderHoldsBecomesActive(t *testing.T) {
	f := setupKeys(t)
	written := f.addKeyFile(t, "written.pem")
	jwk, err := json.Marshal(f.held(t)[written].Key.PublicJWK())
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(f.dir, "written.pem"))
	if err != nil {
		t.Fatal(err)
	}
	f.removeKeyFile(t, "written.pem")
	f.exec(t, `INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at)
		VALUES ($1, 'token', 'ES256', $2, 'next', $3)`, written, jwk, epoch.Add(-time.Hour))
	f.rotate(t)
	if got := f.statuses(t, written); !slices.Equal(got, []string{"next"}) {
		t.Fatalf("a key that no file holds became %v", got)
	}
	f.expectEvents(t, 0)

	// The leader's key becomes active, and supersedes the older one.
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	if got := f.statuses(t, written, a); !slices.Equal(got, []string{"retired", "active"}) {
		t.Fatalf("statuses %v, want retired and active", got)
	}

	// A withdrawn key whose file is still there stays withdrawn, and a
	// retired key whose file comes back stays retired.
	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{
		KeyID: a, Reason: "compromised", Host: "core-0", NoReplacement: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "written.pem"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(f.keyEvents(t))
	f.clk.Advance(agentid.PromotionDelay)
	f.rotate(t)
	if got := f.statuses(t, written, a); !slices.Equal(got, []string{"retired", "withdrawn"}) {
		t.Fatalf("statuses %v, want retired and withdrawn", got)
	}
	f.expectEvents(t, before)
}

// exec runs a statement as the runtime role.
func (f *keysFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// A next or a retired key is withdrawn with a reason and no other choice,
// once: it is final.
func TestANextOrRetiredKeyIsWithdrawnOnce(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	b := f.addKeyFile(t, "b.pem")
	f.rotate(t)
	f.clk.Advance(agentid.PromotionDelay)
	f.rotate(t)
	c := f.addKeyFile(t, "c.pem")
	f.rotate(t)
	for range 4 {
		f.awaitAnnouncement(t)
	}
	before := len(f.keyEvents(t))

	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{KeyID: c, Reason: "suspected_compromise", Host: "core-0", Promote: b}); refusedWith(t, "a replacement for a next key", err, agentid.Invalid) == "" {
		t.Fatal("a replacement was chosen for a next key")
	}
	f.clk.Advance(time.Minute)
	for _, k := range []struct{ kid, status string }{{c, "next"}, {a, "retired"}} {
		if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{KeyID: k.kid, Reason: "suspected_compromise", Host: "core-0"}); err != nil {
			t.Fatalf("withdrawing the %s key: %v", k.status, err)
		}
		f.awaitAnnouncement(t)
		row := f.key(t, k.kid)
		if row.status != "withdrawn" || row.reason == nil || *row.reason != "suspected_compromise" {
			t.Errorf("the %s key: status %s, reason %v", k.status, row.status, row.reason)
		}
		equalTime(t, "withdrawn_at", row.withdrawn, f.clk.Now())
		detail := refusedWith(t, "a second withdrawal", f.tokens.Withdraw(context.Background(),
			agentid.Withdrawal{KeyID: k.kid, Reason: "compromised", Host: "core-0"}), agentid.Conflict)
		if !strings.Contains(detail, "withdrawn already") {
			t.Errorf("a second withdrawal: %q", detail)
		}
	}
	if got := f.statuses(t, b); !slices.Equal(got, []string{"active"}) {
		t.Errorf("the active key became %v", got)
	}
	f.expectEvents(t, before,
		"withdrawn key_id="+c+" previous_status=next reason=suspected_compromise host=core-0",
		"withdrawn key_id="+a+" previous_status=retired reason=suspected_compromise host=core-0")
}

// Plan P1-05, decision 5: keys of one directory may leak together, so the
// active key is withdrawn only with an explicit choice: the next key to make
// active in its place, which the host holds, or no replacement when no key
// is next.
func TestTheActiveKeyIsWithdrawnOnlyWithAnExplicitChoice(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	b := f.addKeyFile(t, "b.pem")
	f.clk.Advance(time.Minute)
	f.rotate(t)
	c := f.addKeyFile(t, "c.pem")
	f.clk.Advance(time.Minute)
	f.rotate(t)
	before := len(f.keyEvents(t))

	unheld := f.held(t)
	delete(unheld, c)
	for _, tt := range []struct {
		name string
		w    agentid.Withdrawal
		want string
	}{
		{"no choice", agentid.Withdrawal{}, "the next keys are " + b + ", " + c},
		{"no replacement while keys are next", agentid.Withdrawal{NoReplacement: true}, "the next keys are " + b + ", " + c},
		{"a key that is not next", agentid.Withdrawal{Promote: a}, "is not next: the next keys are " + b + ", " + c},
		{"a key that the host lacks", agentid.Withdrawal{Promote: c, Held: unheld}, "does not hold the private half"},
	} {
		tt.w.KeyID, tt.w.Reason, tt.w.Host = a, "compromised", "core-0"
		if tt.w.Held == nil {
			tt.w.Held = f.held(t)
		}
		if detail := refusedWith(t, tt.name, f.tokens.Withdraw(context.Background(), tt.w), agentid.Conflict); !strings.Contains(detail, tt.want) {
			t.Errorf("%s: %q, want it to say %q", tt.name, detail, tt.want)
		}
	}
	f.expectEvents(t, before)

	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{
		KeyID: a, Reason: "compromised", Host: "whitetower-7d9f8c6b5-x2k4q", Promote: c, Held: f.held(t),
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.statuses(t, a, b, c); !slices.Equal(got, []string{"withdrawn", "retired", "active"}) {
		t.Fatalf("statuses %v, want a withdrawn, b superseded and c active", got)
	}
	equalTime(t, "activated_at", f.key(t, c).activated, f.clk.Now())
	f.expectEvents(t, before,
		"withdrawn key_id="+a+" previous_status=active reason=compromised host=whitetower-7d9f8c6b5-x2k4q promoted="+c,
		"changed change=activated key_id="+c+" cause=withdrawal replaces="+a,
		"changed change=retired key_id="+b+" replaced_by="+c)
}

// With no key next, the active key is withdrawn with no replacement: no key
// is active until a new key is added, which the rotation makes active at
// once.
func TestWithNoReplacementTheNextKeyAddedIsActiveAtOnce(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	if detail := refusedWith(t, "no choice", f.tokens.Withdraw(context.Background(), agentid.Withdrawal{
		KeyID: a, Reason: "compromised", Host: "core-0",
	}), agentid.Conflict); !strings.Contains(detail, "no key is next") {
		t.Errorf("no choice: %q", detail)
	}
	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{KeyID: a, Reason: "compromised", Host: "core-0", NoReplacement: true}); err != nil {
		t.Fatal(err)
	}
	f.removeKeyFile(t, "a.pem")
	f.clk.Advance(time.Minute)
	b := f.addKeyFile(t, "b.pem")
	f.rotate(t)
	if got := f.statuses(t, a, b); !slices.Equal(got, []string{"withdrawn", "active"}) {
		t.Fatalf("statuses %v, want withdrawn and active", got)
	}
	f.expectEvents(t, 2,
		"withdrawn key_id="+a+" previous_status=active reason=compromised host=core-0",
		"changed change=published key_id="+b,
		"changed change=activated key_id="+b+" cause=no_active_key")
}

// What a withdrawal refuses, it refuses before it changes anything.
func TestAWithdrawalRefusesWhatItCannotDo(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	b := f.addKeyFile(t, "b.pem")
	f.rotate(t)
	checkpoint := keys.NewEd25519(make([]byte, 64))
	jwk, err := json.Marshal(checkpoint.PublicJWK())
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status)
		VALUES ($1, 'checkpoint', 'EdDSA', $2, 'active')`, checkpoint.ID(), jwk)
	before := len(f.keyEvents(t))
	for _, tt := range []struct {
		name string
		w    agentid.Withdrawal
		kind agentid.RefusalKind
		want string
	}{
		{"no reason", agentid.Withdrawal{KeyID: b, Host: "core-0"}, agentid.Invalid, "is not one of compromised, suspected_compromise, published_in_error"},
		{"another reason", agentid.Withdrawal{KeyID: b, Reason: "rotated", Host: "core-0"}, agentid.Invalid, "is not one of"},
		{"no host", agentid.Withdrawal{KeyID: b, Reason: "compromised"}, agentid.Invalid, "from 1 to 255 characters"},
		{"a long host", agentid.Withdrawal{KeyID: b, Reason: "compromised", Host: strings.Repeat("h", 256)}, agentid.Invalid, "from 1 to 255 characters"},
		{"both choices", agentid.Withdrawal{KeyID: a, Reason: "compromised", Host: "core-0", Promote: b, NoReplacement: true}, agentid.Invalid, "either"},
		{"an unknown key", agentid.Withdrawal{KeyID: "unknown", Reason: "compromised", Host: "core-0"}, agentid.NotFound, `no signing key "unknown"`},
		{"the checkpoint key", agentid.Withdrawal{KeyID: checkpoint.ID(), Reason: "compromised", Host: "core-0"}, agentid.Invalid, "only token keys are withdrawn"},
	} {
		if detail := refusedWith(t, tt.name, f.tokens.Withdraw(context.Background(), tt.w), tt.kind); !strings.Contains(detail, tt.want) {
			t.Errorf("%s: %q, want it to say %q", tt.name, detail, tt.want)
		}
	}
	if got := f.statuses(t, a, b, checkpoint.ID()); !slices.Equal(got, []string{"active", "next", "active"}) {
		t.Errorf("statuses %v, want nothing changed", got)
	}
	f.expectEvents(t, before)
}

// A replica whose clock is behind another's keeps each key's times in
// order: a change takes the latest time that the keys it changes recorded,
// whether a retirement, an activation or a creation. Each step below fails
// unless one of them is taken.
func TestARotationKeepsTimesInOrderWhenAClockIsBehind(t *testing.T) {
	f := setupKeys(t)
	ahead := clocktest.New(epoch.Add(time.Hour))
	rotateAhead := func() {
		t.Helper()
		if err := f.tokenKeys(ahead).Rotate(context.Background(), f.held(t)); err != nil {
			t.Fatal(err)
		}
	}
	withdraw := func(w agentid.Withdrawal) {
		t.Helper()
		w.Reason, w.Host, w.Held = "compromised", "core-1", f.held(t)
		if err := f.tokens.Withdraw(context.Background(), w); err != nil {
			t.Fatal(err)
		}
	}
	// The replica ahead makes a active, then b in its place.
	a := f.addKeyFile(t, "a.pem")
	rotateAhead()
	b := f.addKeyFile(t, "b.pem")
	rotateAhead()
	ahead.Advance(agentid.PromotionDelay)
	rotateAhead()

	// The replica behind withdraws the retired key, at its retirement.
	withdraw(agentid.Withdrawal{KeyID: a})
	equalTime(t, "a's withdrawn_at", f.key(t, a).withdrawn, ahead.Now())
	// It makes active, in place of b, a key that the replica ahead published
	// after b's activation: at the new key's creation.
	ahead.Advance(time.Minute)
	c := f.addKeyFile(t, "c.pem")
	rotateAhead()
	withdraw(agentid.Withdrawal{KeyID: b, Promote: c})
	equalTime(t, "c's activated_at", f.key(t, c).activated, ahead.Now())
	// It withdraws the active key with no replacement: at its activation.
	withdraw(agentid.Withdrawal{KeyID: c, NoReplacement: true})
	equalTime(t, "c's withdrawn_at", f.key(t, c).withdrawn, ahead.Now())
}

// The job rotates the keys that its replica's set holds: none while the set
// cannot read its directory, whose metric and log tell why.
func TestTheJobRotatesTheKeysThatItsReplicaHolds(t *testing.T) {
	f := setupKeys(t)
	f.addKeyFile(t, "a.pem")
	set := f.keySet(filepath.Join(f.dir, "missing"))
	set.Refresh(context.Background())
	if err := f.tokens.Job(set.KeySet).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(f.keyEvents(t)); n != 0 {
		t.Fatalf("%d events, want none", n)
	}
	set = f.keySet(f.dir)
	set.Refresh(context.Background())
	if err := f.tokens.Job(set.KeySet).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(f.keyEvents(t)); n != 2 {
		t.Fatalf("%d events, want the key published and made active", n)
	}
}

// The list shows every token key, oldest first, and changes nothing.
func TestTheListShowsEveryTokenKey(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	f.clk.Advance(time.Minute)
	b := f.addKeyFile(t, "b.pem")
	f.rotate(t)
	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{KeyID: b, Reason: "published_in_error", Host: "core-0"}); err != nil {
		t.Fatal(err)
	}
	list, err := f.tokens.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].KeyID != a || list[0].Status != "active" || list[1].KeyID != b ||
		list[1].Status != "withdrawn" || list[1].WithdrawalReason != "published_in_error" {
		t.Fatalf("list %+v", list)
	}
	equalTime(t, "activated_at", list[0].ActivatedAt, epoch)
	equalTime(t, "withdrawn_at", list[1].WithdrawnAt, epoch.Add(time.Minute))
}
