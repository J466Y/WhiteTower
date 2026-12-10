package agentid_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/metrics"
)

// replica is a replica's key set, with its metrics.
type replica struct {
	*agentid.KeySet
	reg *prometheus.Registry
}

// keySet returns the key set of a replica that reads the directory given,
// on the fixture's database and clock.
func (f *keysFixture) keySet(dir string) replica { return f.keySetOn(f.pool, dir) }

// keySetOn returns the key set of a replica that reads pool.
func (f *keysFixture) keySetOn(pool *db.DB, dir string) replica {
	reg := prometheus.NewRegistry()
	return replica{agentid.NewKeySet(agentid.KeySetOptions{
		DB: pool, Clock: f.clk, Dir: dir, Logger: slog.New(slog.DiscardHandler), Metrics: metrics.NewTokenKeys(reg),
	}), reg}
}

// gauge returns the value of a gauge of the replica, with the label given if
// any.
func (r replica) gauge(t *testing.T, name, reason string) float64 {
	t.Helper()
	families, err := r.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, m := range family.GetMetric() {
			if reason == "" || (len(m.GetLabel()) == 1 && m.GetLabel()[0].GetValue() == reason) {
				return m.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("no gauge %s{reason=%q}", name, reason)
	return 0
}

// unavailable returns the reason the replica's metric gives for why it
// cannot sign, empty when it can.
func (r replica) unavailable(t *testing.T) string {
	t.Helper()
	var reasons []string
	for _, reason := range []string{"no_active_key", "private_key_missing", "stale"} {
		if r.gauge(t, "whitetower_token_signing_unavailable", reason) == 1 {
			reasons = append(reasons, reason)
		}
	}
	return strings.Join(reasons, ",")
}

// jwks returns the IDs of the keys of the replica's JWKS, and the JWKS.
func (r replica) jwks(t *testing.T) ([]string, agentid.JWKS) {
	t.Helper()
	doc, err := r.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(doc.Body, &set); err != nil {
		t.Fatal(err)
	}
	if set.Keys == nil {
		t.Errorf("the JWKS %s has no list of keys", doc.Body)
	}
	var kids []string
	for _, k := range set.Keys {
		kids = append(kids, k["kid"])
	}
	slices.Sort(kids)
	return kids, doc
}

// sorted returns the IDs given, sorted.
func sorted(kids ...string) []string { return slices.Sorted(slices.Values(kids)) }

// A replica publishes the next, active and recently retired keys whose
// private halves it holds, never a withdrawn one, nor one retired for longer
// than the lifetime of its last token, and signs with the active key.
func TestAReplicaPublishesTheKeysItHoldsAndSignsWithTheActiveOne(t *testing.T) {
	f := setupKeys(t)
	old := f.addKeyFile(t, "old.pem")
	f.rotate(t)
	retired := f.addKeyFile(t, "retired.pem")
	f.rotate(t)
	f.clk.Advance(agentid.PromotionDelay)
	f.rotate(t)
	active := f.addKeyFile(t, "active.pem")
	f.clk.Advance(agentid.RetiredWindow)
	f.rotate(t)
	f.clk.Advance(agentid.PromotionDelay)
	f.rotate(t)
	retiredAt := f.clk.Now()
	next, withdrawn := f.addKeyFile(t, "next.pem"), f.addKeyFile(t, "withdrawn.pem")
	f.rotate(t)
	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{KeyID: withdrawn, Reason: "published_in_error", Host: "core-0"}); err != nil {
		t.Fatal(err)
	}
	if got := f.statuses(t, old, retired, active, next, withdrawn); !slices.Equal(got, []string{"retired", "retired", "active", "next", "withdrawn"}) {
		t.Fatalf("statuses %v", got)
	}

	r := f.keySet(f.dir)
	r.Refresh(context.Background())
	kids, doc := r.jwks(t)
	if want := sorted(retired, active, next); !slices.Equal(kids, want) {
		t.Fatalf("JWKS %v, want %v", kids, want)
	}
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(doc.Body, &set); err != nil {
		t.Fatal(err)
	}
	held := f.held(t)
	for _, k := range set.Keys {
		want := held[k["kid"]].Key.PublicJWK()
		want["kid"], want["alg"], want["use"] = k["kid"], "ES256", "sig"
		if !maps.Equal(k, want) {
			t.Errorf("JWK %v, want %v", k, want)
		}
	}
	signer, err := r.Signer()
	if err != nil || signer.ID() != active || signer.Algorithm() != "ES256" {
		t.Fatalf("signer %v, %v; want the active key", signer, err)
	}
	if got := r.unavailable(t); got != "" {
		t.Errorf("the replica cannot sign: %s", got)
	}
	if n := r.gauge(t, "whitetower_token_keys_published", ""); n != 3 {
		t.Errorf("%v keys published, want 3", n)
	}

	// The ETag changes with the set, and only with it.
	r.Refresh(context.Background())
	if _, again := r.jwks(t); again.ETag != doc.ETag || !strings.HasPrefix(doc.ETag, `"`) {
		t.Errorf("ETag %s, then %s for the same set", doc.ETag, again.ETag)
	}
	f.clk.Advance(agentid.RetiredWindow - time.Second)
	r.Refresh(context.Background())
	if kids, _ := r.jwks(t); !slices.Equal(kids, sorted(retired, active, next)) {
		t.Errorf("a second before the end of its window, JWKS %v", kids)
	}
	if !retiredAt.Add(agentid.RetiredWindow).Equal(f.clk.Now().Add(time.Second)) {
		t.Fatal("the test lost track of the time")
	}
	f.clk.Advance(time.Second)
	r.Refresh(context.Background())
	if kids, later := r.jwks(t); !slices.Equal(kids, sorted(active, next)) || later.ETag == doc.ETag {
		t.Errorf("at the end of its window, JWKS %v with ETag %s, want the retired key gone and a new ETag", kids, later.ETag)
	}
}

// Plan P1-05, decision 2: a replica whose directory lacks the active key
// answers unavailable for its JWKS, which would lack the key that signs, and
// for its signer, and says why in its metric. A key file it gains is read
// at the next turn.
func TestAReplicaThatLacksTheActiveKeyAnswersUnavailable(t *testing.T) {
	f := setupKeys(t)
	f.addKeyFile(t, "a.pem")
	f.rotate(t)
	next := f.addKeyFile(t, "b.pem")
	f.rotate(t)
	content, err := os.ReadFile(filepath.Join(f.dir, "a.pem"))
	if err != nil {
		t.Fatal(err)
	}
	f.removeKeyFile(t, "a.pem")

	r := f.keySet(f.dir)
	r.Refresh(context.Background())
	if _, err := r.JWKS(); !errors.Is(err, agentid.ErrKeysUnavailable) || !strings.Contains(err.Error(), "private_key_missing") {
		t.Errorf("JWKS: %v, want the keys unavailable", err)
	}
	if _, err := r.Signer(); !errors.Is(err, agentid.ErrKeysUnavailable) {
		t.Errorf("signer: %v, want the keys unavailable", err)
	}
	if got := r.unavailable(t); got != "private_key_missing" {
		t.Errorf("metric %q, want private_key_missing", got)
	}
	if held := r.Held(); len(held) != 1 || held[next].File != "b.pem" {
		t.Errorf("held %v", held)
	}

	if err := os.WriteFile(filepath.Join(f.dir, "a.pem"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	r.Refresh(context.Background())
	if _, err := r.Signer(); err != nil {
		t.Errorf("signer with the key file back: %v", err)
	}
	if got := r.unavailable(t); got != "" {
		t.Errorf("metric %q, want none", got)
	}
}

// With no key active, a replica signs nothing, and still publishes the keys
// that verify the tokens signed before.
func TestAReplicaWithNoActiveKeyPublishesButSignsNothing(t *testing.T) {
	f := setupKeys(t)
	a := f.addKeyFile(t, "a.pem")
	f.rotate(t)
	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{KeyID: a, Reason: "compromised", Host: "core-0", NoReplacement: true}); err != nil {
		t.Fatal(err)
	}
	r := f.keySet(f.dir)
	r.Refresh(context.Background())
	if kids, _ := r.jwks(t); len(kids) != 0 {
		t.Errorf("JWKS %v, want no key", kids)
	}
	if _, err := r.Signer(); !errors.Is(err, agentid.ErrKeysUnavailable) || !strings.Contains(err.Error(), "no_active_key") {
		t.Errorf("signer: %v, want no active key", err)
	}
	if got := r.unavailable(t); got != "no_active_key" {
		t.Errorf("metric %q, want no_active_key", got)
	}
}

// Plan P1-05, decision 3: a request reads neither the database nor a file,
// and a replica that has not read its keys from the database for 30 seconds
// stops answering for them, rather than keep publishing a key that may have
// been withdrawn, until it reads them again.
func TestAReplicaStopsAnsweringForItsKeysOnceStale(t *testing.T) {
	f := setupKeys(t)
	active := f.addKeyFile(t, "a.pem")
	f.rotate(t)

	r := f.keySet(f.dir)
	if _, err := r.JWKS(); !errors.Is(err, agentid.ErrKeysUnavailable) {
		t.Errorf("JWKS before the first read: %v", err)
	}
	r.Refresh(context.Background())
	failed, cancel := context.WithCancel(context.Background())
	cancel()
	r.Refresh(failed)
	f.clk.Advance(agentid.StaleAfter)
	if kids, _ := r.jwks(t); !slices.Equal(kids, []string{active}) {
		t.Errorf("JWKS %v 30 seconds after the last read", kids)
	}
	f.clk.Advance(time.Millisecond)
	if _, err := r.JWKS(); !errors.Is(err, agentid.ErrKeysUnavailable) || !strings.Contains(err.Error(), "stale") {
		t.Errorf("JWKS: %v, want the keys stale", err)
	}
	if _, err := r.Signer(); !errors.Is(err, agentid.ErrKeysUnavailable) {
		t.Errorf("signer: %v, want the keys stale", err)
	}
	r.Refresh(failed)
	if got := r.unavailable(t); got != "stale" {
		t.Errorf("metric %q, want stale", got)
	}
	r.Refresh(context.Background())
	if _, err := r.Signer(); err != nil {
		t.Errorf("signer once read again: %v", err)
	}
	if got := r.unavailable(t); got != "" {
		t.Errorf("metric %q once read again, want none", got)
	}

	// Without its database, and without its directory, a replica serves
	// what it read last.
	pool := f.database.OpenReplica(t, "replica-b")
	b := f.keySetOn(pool, f.dir)
	b.Refresh(context.Background())
	pool.Close()
	f.removeKeyFile(t, "a.pem")
	if kids, _ := b.jwks(t); !slices.Equal(kids, []string{active}) {
		t.Errorf("JWKS %v without the database", kids)
	}
	if _, err := b.Signer(); err != nil {
		t.Errorf("signer without the database: %v", err)
	}
}

// Plan P1-05, decision 3: a change announced reaches every replica at once,
// without waiting for the next turn of their reads.
func TestAnAnnouncedChangeReachesEveryReplica(t *testing.T) {
	f := setupKeys(t)
	f.addKeyFile(t, "a.pem")
	f.rotate(t)
	next := f.addKeyFile(t, "b.pem")
	f.rotate(t)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	var replicas []replica
	for _, name := range []string{"replica-a", "replica-b"} {
		r := f.keySetOn(f.database.OpenReplica(t, name), f.dir)
		cancel, err := f.bus.Subscribe("signing_keys", r)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { r.Run(ctx); close(done) }()
		t.Cleanup(func() { stop(); <-done; cancel() })
		replicas = append(replicas, r)
	}
	publishes := func(r replica, kid string) bool {
		doc, err := r.JWKS()
		return err == nil && strings.Contains(string(doc.Body), kid)
	}
	for _, r := range replicas {
		eventually(t, func() bool { return publishes(r, next) })
	}
	if err := f.tokens.Withdraw(context.Background(), agentid.Withdrawal{KeyID: next, Reason: "compromised", Host: "core-0"}); err != nil {
		t.Fatal(err)
	}
	for _, r := range replicas {
		eventually(t, func() bool { return !publishes(r, next) })
	}
}

// A replica reads its keys again every 10 seconds, so that it sees a change
// whose announcement it missed.
func TestAReplicaReadsItsKeysAgainEveryTenSeconds(t *testing.T) {
	f := setupKeys(t)
	f.addKeyFile(t, "a.pem")
	f.rotate(t)
	r := f.keySet(f.dir)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	f.clk.WaitTimers(t, 1)

	next := f.addKeyFile(t, "b.pem")
	f.rotate(t)
	if kids, _ := r.jwks(t); len(kids) != 1 {
		t.Fatalf("JWKS %v before the replica read again", kids)
	}
	f.clk.Advance(10 * time.Second)
	eventually(t, func() bool { kids, _ := r.jwks(t); return slices.Contains(kids, next) })
}

// eventually waits for cond, which another goroutine makes true.
func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}
