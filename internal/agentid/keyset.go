package agentid

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/J466Y/WhiteTower/internal/agentid/agentiddb"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/metrics"
)

// How each replica keeps its token keys current (plan P1-05, decision 3).
const (
	// refreshEvery is how often a replica reads its key directory and the
	// keys' rotation state again, besides whenever a change is announced.
	refreshEvery = 10 * time.Second
	// staleAfter is how long a replica answers for its keys after its last
	// successful read of the database: then it publishes no JWKS and signs
	// nothing, rather than keep publishing a key that may have been
	// withdrawn.
	staleAfter = 30 * time.Second
	// readTimeout bounds a read of the database.
	readTimeout = 2 * time.Second
	// revokedWindow is how long the tokens of a revoked credential may
	// live: the gate refuses the credential once its revocation commits, and
	// the last token issued before lives for maxTokenLifetime at most, on
	// clocks clockSkew apart.
	revokedWindow = maxTokenLifetime + clockSkew
)

// Why a replica cannot sign access tokens, as the metric
// whitetower_token_signing_unavailable names it (plan P1-05, decision 9).
const (
	reasonNoActiveKey       = "no_active_key"
	reasonPrivateKeyMissing = "private_key_missing"
	reasonStale             = "stale"
)

// ErrKeysUnavailable is returned while a replica cannot answer for its token
// keys: it has not read them from the database for staleAfter, or its key
// directory lacks the active key, so that its JWKS would lack the key that
// signs. A verifier then keeps the JWKS it has, rather than replace it with
// an incomplete one. Signer returns it too while no key is active.
var ErrKeysUnavailable = errors.New("the token keys are unavailable")

// KeySetOptions are what a replica's token keys need from the rest of the
// core.
type KeySetOptions struct {
	// DB holds the keys' rotation state.
	DB *db.DB
	// Clock tells when the keys were last read.
	Clock clock.Clock
	// Dir is the directory of the keys' private halves.
	Dir     string
	Logger  *slog.Logger
	Metrics *metrics.TokenKeys
}

// KeySet is a replica's token keys, in memory: the keys of its directory
// whose rotation state allows them, as a JWKS ready to serve and as the keys
// that verify access tokens, the active key, which signs, and the
// credentials revoked within revokedWindow, whose live tokens the verifier
// refuses. A request reads neither the database nor a file. Run reads the
// directory and the database every refreshEvery, and at once when a change
// is announced: KeySet is the notify.Subscriber of the channels KeysChannel
// and CredentialsChannel.
type KeySet struct {
	db      *db.DB
	clk     clock.Clock
	dir     string
	logger  *slog.Logger
	metrics *metrics.TokenKeys
	wake    chan struct{}
	state   atomic.Pointer[keyState]

	// Only Run's goroutine uses these, to log each change of state once.
	problems string // the directory's problems as last logged
	reason   string // why the replica could not sign, as last logged
	failing  bool   // whether the last read of the database failed
}

// keyState is what a replica knows of its token keys.
type keyState struct {
	// held are the keys of the directory as last read: none when it could
	// not be read.
	held map[string]keys.DirKey
	// readAt is the time of the last successful read of the database, the
	// zero time before the first one; what follows comes from it.
	readAt    time.Time
	jwks      JWKS
	published int
	active    keys.Signer // nil when the replica cannot sign
	reason    string      // why it cannot sign, empty when it can
	// verifiers are the public halves of the keys of the JWKS, by kid.
	verifiers map[string]crypto.PublicKey
	// revoked are the thumbprints of the credentials revoked within
	// revokedWindow.
	revoked map[string]bool
}

// JWKS is a JSON Web Key Set (RFC 7517, section 5), as served.
type JWKS struct {
	Body []byte
	// ETag is a strong entity tag of the body (RFC 9110, section 8.8.3).
	ETag string
}

// NewKeySet returns a replica's token keys, which answer for nothing until
// Run first reads them.
func NewKeySet(opts KeySetOptions) *KeySet {
	return &KeySet{
		db: opts.DB, clk: opts.Clock, dir: opts.Dir, logger: opts.Logger, metrics: opts.Metrics,
		wake: make(chan struct{}, 1),
	}
}

// Receive implements notify.Subscriber: a change of the keys, or a
// revocation of credentials, was announced.
func (s *KeySet) Receive(string) { s.poke() }

// Resync implements notify.Subscriber: a change may have been missed.
func (s *KeySet) Resync() { s.poke() }

// poke asks Run to read the keys again. Requests made before it reads
// coalesce into one read.
func (s *KeySet) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run keeps the keys current until ctx ends.
func (s *KeySet) Run(ctx context.Context) {
	for {
		s.refresh(ctx)
		t := s.clk.NewTimer(refreshEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		case <-s.wake:
			t.Stop()
		}
	}
}

// JWKS returns the keys that verify access tokens, or ErrKeysUnavailable.
func (s *KeySet) JWKS() (JWKS, error) {
	st, err := s.verification()
	if err != nil {
		return JWKS{}, err
	}
	return st.jwks, nil
}

// verification returns what verifies access tokens: the keys of the JWKS
// and the credentials revoked recently. It returns ErrKeysUnavailable
// whenever the JWKS would answer 503, so that the verifier and the JWKS
// follow one rule, and a replica never verifies with keys that it cannot
// answer for (the review's decision on question 5).
func (s *KeySet) verification() (*keyState, error) {
	st, reason := s.current()
	if reason == reasonStale || reason == reasonPrivateKeyMissing {
		return nil, fmt.Errorf("%w: %s", ErrKeysUnavailable, reason)
	}
	return st, nil
}

// Signer returns the active key, which signs access tokens, or
// ErrKeysUnavailable with the reason why the replica cannot sign.
func (s *KeySet) Signer() (keys.Signer, error) {
	st, reason := s.current()
	if reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrKeysUnavailable, reason)
	}
	return st.active, nil
}

// Held returns the keys of the directory as last read: none before the
// first read, or when the directory could not be read.
func (s *KeySet) Held() map[string]keys.DirKey {
	st := s.state.Load()
	if st == nil {
		return nil
	}
	return st.held
}

// current returns the state, and why the replica cannot sign now.
func (s *KeySet) current() (*keyState, string) {
	st := s.state.Load()
	if st == nil || st.readAt.IsZero() || s.clk.Now().Sub(st.readAt) > staleAfter {
		return st, reasonStale
	}
	return st, st.reason
}

// refresh reads the directory and the keys' rotation state once. When the
// database does not answer, the replica keeps what it read last, until it
// is stale.
func (s *KeySet) refresh(ctx context.Context) {
	next := &keyState{held: s.readDir()}
	if prev := s.state.Load(); prev != nil {
		next.readAt, next.jwks, next.published, next.active, next.reason = prev.readAt, prev.jwks, prev.published, prev.active, prev.reason
		next.verifiers, next.revoked = prev.verifiers, prev.revoked
	}
	if err := s.read(ctx, next); err != nil {
		level := slog.LevelDebug
		if !s.failing {
			s.failing, level = true, slog.LevelWarn
		}
		s.logger.Log(ctx, level, "token keys: reading their state failed; this replica stops answering for them 30 seconds after its last read",
			"error", err.Error())
	} else if s.failing {
		s.failing = false
		s.logger.InfoContext(ctx, "token keys: reading their state again")
	}
	s.state.Store(next)
	s.report(ctx)
}

// readDir reads the key directory, and logs what it skipped whenever that
// changes. A directory that cannot be read holds no key.
func (s *KeySet) readDir() map[string]keys.DirKey {
	held, problems, err := keys.ReadDir(s.dir)
	if err != nil {
		problems = []error{err}
	}
	texts := make([]string, len(problems))
	for i, p := range problems {
		texts[i] = p.Error()
	}
	if joined := strings.Join(texts, "\n"); joined != s.problems {
		s.problems = joined
		for _, text := range texts {
			s.logger.Warn("token keys: the key directory holds a file that is not a key, or cannot be read", "error", text)
		}
	}
	return held
}

// read reads the rotation state of the keys held, and of the active key, and
// the credentials revoked recently, and sets what follows from them. Both
// windows start from the replica's clock, as the times they compare with
// come from the application's.
func (s *KeySet) read(ctx context.Context, st *keyState) error {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	now := s.clk.Now()
	retiredAfter, revokedAfter := now.Add(-retiredWindow), now.Add(-revokedWindow)
	q := agentiddb.New(s.db)
	rows, err := q.PublishedTokenKeys(ctx, agentiddb.PublishedTokenKeysParams{
		KeyIds: slices.Sorted(maps.Keys(st.held)), RetiredAfter: &retiredAfter,
	})
	if err != nil {
		return err
	}
	revoked, err := q.RevokedCredentials(ctx, &revokedAfter)
	if err != nil {
		return err
	}
	st.revoked = make(map[string]bool, len(revoked))
	for _, thumbprint := range revoked {
		st.revoked[thumbprint] = true
	}
	// An empty set is a list, never null.
	published := []map[string]string{}
	st.verifiers = map[string]crypto.PublicKey{}
	st.active, st.reason = nil, reasonNoActiveKey
	for _, r := range rows {
		k, held := st.held[r.KeyID]
		if r.Status == "active" {
			st.reason = reasonPrivateKeyMissing
			if held {
				st.active, st.reason = k.Key, ""
			}
		}
		if held {
			jwk := k.Key.PublicJWK()
			jwk["kid"], jwk["alg"], jwk["use"] = r.KeyID, k.Key.Algorithm(), "sig"
			published = append(published, jwk)
			st.verifiers[r.KeyID] = k.Key.Public()
		}
	}
	body, err := json.Marshal(map[string]any{"keys": published})
	if err != nil {
		return fmt.Errorf("encoding the JWKS: %w", err)
	}
	sum := sha256.Sum256(body)
	st.jwks = JWKS{Body: body, ETag: `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`}
	st.published, st.readAt = len(published), now
	return nil
}

// report sets the metrics, and logs a change of whether the replica can
// sign.
func (s *KeySet) report(ctx context.Context) {
	st, reason := s.current()
	s.metrics.Unavailable(reason)
	if st != nil {
		s.metrics.Published(st.published)
	}
	if reason == s.reason {
		return
	}
	s.reason = reason
	if reason == "" {
		s.logger.InfoContext(ctx, "token keys: this replica signs access tokens again")
		return
	}
	s.logger.ErrorContext(ctx, "token keys: this replica cannot sign access tokens", "reason", reason)
}
