package agentid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/J466Y/WhiteTower/internal/agentid/agentiddb"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/jobs"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// The keys that sign access tokens (plan P1-05, step 1; the decisions of
// the review of 2026-12-03 and of pull request 2). A key's private half is
// read from a directory on every replica, and never enters the database,
// which keeps its public half and its rotation state in signing_keys:
//
//   - next: published in the JWKS, not used yet;
//   - active: signs access tokens, one at a time;
//   - retired: signs no more, and stays published until every token it may
//     have signed has expired;
//   - withdrawn: taken out of service and out of every JWKS in an
//     emergency, for good.
//
// A leader job publishes each key of its directory as next, makes the
// newest next key active once every verifier has it, and retires the key it
// replaces; the emergency withdrawal is the command whitetower keys
// withdraw. Both take the same advisory lock, write every time from the
// application's clock, record each change in the audit log, and tell every
// replica once they commit. Only keys whose private half the host holds are
// published or made active, so that whoever can write the database alone
// publishes no key.

// The timings of the rotation (plan P1-05, decision 4).
const (
	// JWKSMaxAge is how long a verifier may keep the JWKS: a withdrawn key
	// leaves the caches of verifiers within it.
	JWKSMaxAge = 300 * time.Second
	// clockSkew is how far apart the clocks of the core's replicas and of
	// verifiers may be.
	clockSkew = time.Minute
	// maxTokenLifetime is the longest lifetime of an access token (plan
	// P1-05, step 6), not the lifetime that a setting chooses below it, so
	// that a longer one never cuts short the time a retired key stays
	// published.
	maxTokenLifetime = 15 * time.Minute
	// secretPropagation is how long a key added to a Kubernetes Secret
	// mounted whole may take to reach every pod: the kubelet's sync period
	// plus its cache. It exceeds staleAfter, so it also covers a replica
	// that reads the database late: every replica publishes a new key within
	// it, or stops answering for its keys.
	secretPropagation = 2 * time.Minute
	// promotionDelay is how long a next key is published before it becomes
	// active: every replica publishes it within secretPropagation, and a
	// verifier keeps a JWKS for JWKSMaxAge.
	promotionDelay = secretPropagation + JWKSMaxAge + clockSkew
	// retiredWindow is how long a retired key stays published: a replica
	// may sign with it for staleAfter after its retirement, until it reads
	// the database again, and its last token lives for maxTokenLifetime. A
	// Secret that reaches a pod late never makes it sign with a retired key.
	retiredWindow = staleAfter + maxTokenLifetime + clockSkew
	// rotateEvery is how often the rotation job runs.
	rotateEvery = 10 * time.Second
)

// keyLockClass marks the transaction-level advisory lock that serializes
// the changes of the token keys: "WTky" in ASCII. Only the rotation job and
// the withdrawal take it. Like the credentials' ("WTcr"), the catalog's
// ("WTct"), the modules' ("WTmd", internal/modules) and the jobs' ("WTjb"),
// it takes the two-key form, whose second key here is 0. Nothing on the halt
// path takes it.
const keyLockClass int32 = 0x57546b79

// KeysChannel is the channel on which a change of the signing keys is
// announced, with the purpose of the keys as its payload. Each replica's
// KeySet subscribes to it.
const KeysChannel = "signing_keys"

// announceTimeout bounds how long a change waits for its notification: the
// replicas read their keys every refreshEvery anyway.
const announceTimeout = time.Second

// The reasons of a withdrawal, as whitetower.signing_key.withdrawn.v1
// records them.
var withdrawalReasons = []string{"compromised", "suspected_compromise", "published_in_error"}

// TokenKeysOptions are what the rotation state needs from the rest of the
// core.
type TokenKeysOptions struct {
	// DB holds the rotation state.
	DB *db.DB
	// Clock dates every change.
	Clock clock.Clock
	// Writer records the audit event of every change.
	Writer *audit.Writer
	// Bus tells every replica of a change.
	Bus    notify.Bus
	Logger *slog.Logger
}

// TokenKeys keeps the rotation state of the token keys.
type TokenKeys struct {
	db     *db.DB
	clk    clock.Clock
	writer *audit.Writer
	bus    notify.Bus
	logger *slog.Logger
}

// NewTokenKeys returns the rotation state of the token keys.
func NewTokenKeys(opts TokenKeysOptions) *TokenKeys {
	return &TokenKeys{db: opts.DB, clk: opts.Clock, writer: opts.Writer, bus: opts.Bus, logger: opts.Logger}
}

// TokenKey is a token key as whitetower keys list shows it.
type TokenKey struct {
	KeyID       string
	Status      string
	CreatedAt   time.Time
	ActivatedAt *time.Time
	RetiredAt   *time.Time
	WithdrawnAt *time.Time
	// WithdrawalReason is empty unless the key is withdrawn.
	WithdrawalReason string
}

// List returns every token key, oldest first. It changes nothing.
func (t *TokenKeys) List(ctx context.Context) ([]TokenKey, error) {
	rows, err := agentiddb.New(t.db).ListTokenKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing the token keys: %w", err)
	}
	list := make([]TokenKey, len(rows))
	for i, r := range rows {
		list[i] = TokenKey{
			KeyID: r.KeyID, Status: r.Status, CreatedAt: r.CreatedAt, ActivatedAt: r.ActivatedAt,
			RetiredAt: r.RetiredAt, WithdrawnAt: r.WithdrawnAt, WithdrawalReason: deref(r.WithdrawalReason),
		}
	}
	return list, nil
}

// Job is the leader job that rotates the token keys with the keys that the
// replica's set holds. While the replica cannot read its key directory, it
// holds no key, so the job publishes and promotes none, and the set's metric
// and log tell why.
func (t *TokenKeys) Job(set *KeySet) jobs.Job {
	return jobs.Job{Name: "token-keys", Schedule: jobs.Every(rotateEvery), Run: func(ctx context.Context) error {
		return t.Rotate(ctx, set.Held())
	}}
}

// rotationRow is a row that the rotation reads.
type rotationRow = agentiddb.TokenKeysToRotateRow

// Rotate publishes as next each key held that the database does not know,
// then makes a next key active: the newest one held, at once when no key is
// active, and otherwise the newest one held that has been published for
// promotionDelay. The active key it replaces is retired, and so are the
// other next keys that are not newer than it, which it supersedes. A key
// that the database knows already, of any purpose and status, is never
// published again.
func (t *TokenKeys) Rotate(ctx context.Context, held map[string]keys.DirKey) error {
	changed := false
	err := t.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := q.LockTokenKeys(ctx, keyLockClass); err != nil {
			return fmt.Errorf("locking the token keys: %w", err)
		}
		rows, err := q.TokenKeysToRotate(ctx, slices.Sorted(maps.Keys(held)))
		if err != nil {
			return fmt.Errorf("reading the token keys: %w", err)
		}
		now := t.clk.Now()
		known := map[string]bool{}
		var active *rotationRow
		var next []rotationRow
		for _, r := range rows {
			known[r.KeyID] = true
			switch {
			case r.Purpose != "token":
			case r.Status == "active":
				active = &r
			case r.Status == "next":
				next = append(next, r)
			}
		}
		for _, kid := range slices.Sorted(maps.Keys(held)) {
			if known[kid] {
				continue
			}
			if err := t.publish(ctx, tx, held[kid].Key, now); err != nil {
				return err
			}
			next = append(next, rotationRow{KeyID: kid, Purpose: "token", Status: "next", CreatedAt: now})
			changed = true
		}
		promoted, cause := promotion(active, next, held, now)
		if promoted == nil {
			return nil
		}
		changed = true
		at := changeTime(now, active, next)
		replaces := ""
		if active != nil {
			// The active key leaves first: one key of a purpose is active
			// at a time.
			replaces = active.KeyID
			if err := t.retire(ctx, tx, active.KeyID, promoted.KeyID, at); err != nil {
				return err
			}
		}
		return t.promote(ctx, tx, *promoted, replaces, next, cause, at)
	})
	if err != nil {
		return err
	}
	if changed {
		t.announce(ctx)
	}
	return nil
}

// changeTime returns the time of a change of the keys given: now, or the
// latest time they recorded when it is later, so that a replica whose clock
// is behind another's keeps each key's times in order.
func changeTime(now time.Time, active *rotationRow, next []rotationRow) time.Time {
	at := now
	if active != nil {
		at = latest(at, active.CreatedAt, deref(active.ActivatedAt))
	}
	for _, r := range next {
		at = latest(at, r.CreatedAt)
	}
	return at
}

// promotion returns the next key to make active, and why: the newest one
// held, ties broken by ID, at once when no key is active, and once it has
// been published for promotionDelay otherwise.
func promotion(active *rotationRow, next []rotationRow, held map[string]keys.DirKey, now time.Time) (*rotationRow, string) {
	var newest *rotationRow
	for i, r := range next {
		if _, ok := held[r.KeyID]; !ok {
			continue
		}
		if active != nil && now.Before(r.CreatedAt.Add(promotionDelay)) {
			continue
		}
		if newest == nil || r.CreatedAt.After(newest.CreatedAt) ||
			(r.CreatedAt.Equal(newest.CreatedAt) && r.KeyID > newest.KeyID) {
			newest = &next[i]
		}
	}
	switch {
	case newest == nil:
		return nil, ""
	case active == nil:
		return newest, "no_active_key"
	default:
		return newest, "scheduled"
	}
}

// publish records a key of the directory as next.
func (t *TokenKeys) publish(ctx context.Context, tx *db.Tx, key keys.ES256, now time.Time) error {
	jwk, err := json.Marshal(key.PublicJWK())
	if err != nil {
		return fmt.Errorf("encoding a token key: %w", err)
	}
	if err := agentiddb.New(tx).InsertTokenKey(ctx, agentiddb.InsertTokenKeyParams{
		KeyID: key.ID(), PublicJwk: jwk, CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("publishing a token key: %w", err)
	}
	return t.record(ctx, tx, keyChange{KeyID: key.ID(), Change: "published"})
}

// promote makes a next key active, in place of the key it replaces, if
// any, and retires the other next keys that are not newer than it, which it
// supersedes: those published in the same turn too, which share its
// creation, or a later turn would promote one of them in its place.
func (t *TokenKeys) promote(ctx context.Context, tx *db.Tx, promoted rotationRow, replaces string, next []rotationRow, cause string, at time.Time) error {
	if err := t.activate(ctx, tx, promoted.KeyID, cause, replaces, at); err != nil {
		return err
	}
	for _, r := range next {
		if r.KeyID != promoted.KeyID && !r.CreatedAt.After(promoted.CreatedAt) {
			if err := t.retire(ctx, tx, r.KeyID, promoted.KeyID, at); err != nil {
				return err
			}
		}
	}
	return nil
}

// activate makes a next key active, and records why.
func (t *TokenKeys) activate(ctx context.Context, tx *db.Tx, kid, cause, replaces string, at time.Time) error {
	n, err := agentiddb.New(tx).ActivateTokenKey(ctx, agentiddb.ActivateTokenKeyParams{KeyID: kid, ActivatedAt: &at})
	if err != nil {
		return fmt.Errorf("activating a token key: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("activating the token key %s: it is not next", kid)
	}
	return t.record(ctx, tx, keyChange{KeyID: kid, Change: "activated", Cause: cause, Replaces: replaces})
}

// retire retires a next or active key in favor of another, and records it.
func (t *TokenKeys) retire(ctx context.Context, tx *db.Tx, kid, replacedBy string, at time.Time) error {
	n, err := agentiddb.New(tx).RetireTokenKey(ctx, agentiddb.RetireTokenKeyParams{KeyID: kid, RetiredAt: &at})
	if err != nil {
		return fmt.Errorf("retiring a token key: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("retiring the token key %s: it is neither next nor active", kid)
	}
	return t.record(ctx, tx, keyChange{KeyID: kid, Change: "retired", ReplacedBy: replacedBy})
}

// keyChange is the data of whitetower.signing_key.changed.v1.
type keyChange struct {
	KeyID      string `json:"key_id"`
	Purpose    string `json:"purpose"`
	Change     string `json:"change"`
	Cause      string `json:"cause,omitempty"`
	Replaces   string `json:"replaces,omitempty"`
	ReplacedBy string `json:"replaced_by,omitempty"`
}

// record records a change of a token key.
func (t *TokenKeys) record(ctx context.Context, tx *db.Tx, c keyChange) error {
	c.Purpose = "token"
	if err := t.writer.Record(ctx, tx, audit.Event{Type: "whitetower.signing_key.changed.v1", Data: c}); err != nil {
		return fmt.Errorf("recording a change of a token key: %w", err)
	}
	return nil
}

// Withdrawal is an emergency withdrawal of a token key: whitetower keys
// withdraw.
type Withdrawal struct {
	// KeyID names the key.
	KeyID string
	// Reason is compromised, suspected_compromise or published_in_error.
	Reason string
	// Promote names a next key to make active in place of the active key
	// withdrawn. The host must hold its private half.
	Promote string
	// NoReplacement accepts that no key is active once the active key is
	// withdrawn, when no key is next: no replica signs access tokens until
	// a new key is added to the key directory.
	NoReplacement bool
	// Host is where the command runs, such as a pod's name, which the audit
	// event records: no event can name the person who ran it.
	Host string
	// Held are the keys of the host's key directory.
	Held map[string]keys.DirKey
}

// keyWithdrawal is the data of whitetower.signing_key.withdrawn.v1.
type keyWithdrawal struct {
	KeyID          string `json:"key_id"`
	Purpose        string `json:"purpose"`
	PreviousStatus string `json:"previous_status"`
	Reason         string `json:"reason"`
	Host           string `json:"host"`
	Promoted       string `json:"promoted,omitempty"`
}

// Withdraw takes a token key out of service and out of every replica's
// JWKS, for good. Withdrawing the active key takes a choice: a next key to
// make active in its place, which supersedes the other next keys that are
// not newer than it, or, when no key is next, no replacement. Keys in one
// directory may leak together, so no other key is trusted in its place
// unless the caller names it.
func (t *TokenKeys) Withdraw(ctx context.Context, w Withdrawal) error {
	if !slices.Contains(withdrawalReasons, w.Reason) {
		return refuse(Invalid, "the reason %q is not one of %s", w.Reason, strings.Join(withdrawalReasons, ", "))
	}
	if w.Host == "" || len(w.Host) > 255 {
		return refuse(Invalid, "the host's name must have from 1 to 255 characters")
	}
	if w.Promote != "" && w.NoReplacement {
		return refuse(Invalid, "choose either a key to promote or no replacement")
	}
	err := t.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := agentiddb.New(tx)
		if err := q.LockTokenKeys(ctx, keyLockClass); err != nil {
			return fmt.Errorf("locking the token keys: %w", err)
		}
		key, err := q.GetSigningKey(ctx, w.KeyID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return refuse(NotFound, "no signing key %q", w.KeyID)
		case err != nil:
			return fmt.Errorf("reading the signing key: %w", err)
		case key.Purpose != "token":
			return refuse(Invalid, "the key %s signs %ss: only token keys are withdrawn", w.KeyID, key.Purpose)
		case key.Status == "withdrawn":
			return refuse(Conflict, "the key %s is withdrawn already", w.KeyID)
		case key.Status != "active" && (w.Promote != "" || w.NoReplacement):
			return refuse(Invalid, "the key %s is %s: a replacement is chosen only for the active key", w.KeyID, key.Status)
		}
		rows, err := q.TokenKeysToRotate(ctx, nil)
		if err != nil {
			return fmt.Errorf("reading the token keys: %w", err)
		}
		var next []rotationRow
		for _, r := range rows {
			if r.Status == "next" && r.KeyID != w.KeyID {
				next = append(next, r)
			}
		}
		var promoted *rotationRow
		if i := slices.IndexFunc(next, func(r rotationRow) bool { return r.KeyID == w.Promote }); i >= 0 {
			promoted = &next[i]
		}
		if key.Status == "active" {
			if err := checkReplacement(w, next, promoted); err != nil {
				return err
			}
		}
		at := changeTime(t.clk.Now(), &rotationRow{CreatedAt: key.CreatedAt, ActivatedAt: key.ActivatedAt}, next)
		at = latest(at, deref(key.RetiredAt))
		n, err := q.WithdrawTokenKey(ctx, agentiddb.WithdrawTokenKeyParams{KeyID: w.KeyID, WithdrawnAt: &at, Reason: &w.Reason})
		if err != nil {
			return fmt.Errorf("withdrawing the token key: %w", err)
		}
		if n != 1 {
			return fmt.Errorf("withdrawing the token key %s: it changed under the lock", w.KeyID)
		}
		data := keyWithdrawal{KeyID: w.KeyID, Purpose: "token", PreviousStatus: key.Status, Reason: w.Reason, Host: w.Host, Promoted: w.Promote}
		if err := t.writer.Record(ctx, tx, audit.Event{Type: "whitetower.signing_key.withdrawn.v1", Data: data}); err != nil {
			return fmt.Errorf("recording the withdrawal: %w", err)
		}
		if promoted == nil {
			return nil
		}
		// The withdrawn key was active: the key chosen replaces it.
		return t.promote(ctx, tx, *promoted, w.KeyID, next, "withdrawal", at)
	})
	if err != nil {
		return err
	}
	t.announce(ctx)
	return nil
}

// checkReplacement checks the choice of a replacement for the active key.
func checkReplacement(w Withdrawal, next []rotationRow, promoted *rotationRow) error {
	kids := make([]string, len(next))
	for i, r := range next {
		kids[i] = r.KeyID
	}
	switch {
	case w.Promote != "" && promoted == nil:
		if len(kids) == 0 {
			return refuse(Conflict, "the key %s is not next: no key is next", w.Promote)
		}
		return refuse(Conflict, "the key %s is not next: the next keys are %s", w.Promote, strings.Join(kids, ", "))
	case w.Promote != "":
		if _, ok := w.Held[w.Promote]; !ok {
			return refuse(Conflict, "this host does not hold the private half of the key %s: run the command where the key directory holds it", w.Promote)
		}
	case len(kids) > 0:
		// No replacement would let the rotation job make a next key active
		// at once, which the caller has not chosen.
		return refuse(Conflict, "the key %s is active: name the next key to make active in its place, or withdraw the next keys first; the next keys are %s",
			w.KeyID, strings.Join(kids, ", "))
	case !w.NoReplacement:
		return refuse(Conflict, "the key %s is active, and no key is next: withdrawing it with no replacement stops every replica from signing access tokens until a new key is added", w.KeyID)
	}
	return nil
}

// announce tells the replicas that the token keys changed. A notification
// only asks them to read sooner, so a failure leaves the change as it is:
// they read it within refreshEvery. It is sent once the change has
// committed, in a statement of its own, so that an emergency withdrawal
// never fails at its commit when the queue of notifications is full
// (docs/development/internals.md).
func (t *TokenKeys) announce(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), announceTimeout)
	defer cancel()
	if err := t.bus.PublishCommitted(ctx, KeysChannel, "token"); err != nil {
		t.logger.WarnContext(ctx, "token keys: announcing a change failed; the replicas read it within 10 seconds",
			"error", err.Error())
	}
}

// latest returns the latest of the times given, the zero time aside.
func latest(first time.Time, others ...time.Time) time.Time {
	for _, t := range others {
		if t.After(first) {
			first = t
		}
	}
	return first
}

// deref returns what p points to, or the zero value.
func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}
