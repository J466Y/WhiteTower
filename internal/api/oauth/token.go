package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/metrics"
	"github.com/J466Y/WhiteTower/internal/platform/ratelimit"
)

// The token endpoint (plan P1-05, step 4; RFC 6749, section 4.4, with the
// client assertions of RFC 7523 and the resource indicators of RFC 8707).
// It checks each request in the order of the review's decisions, the cheap
// checks first, so that a flood of forged requests costs no database read,
// and never delays a halt:
//
//  1. the size of the body, then the limit per client address;
//  2. whether the replica can sign, which it knows from memory;
//  3. the form: each parameter at most once, the grant type, the assertion
//     type, no scope, and exactly one resource that the core serves;
//  4. the assertion's form, before any key is read;
//  5. a slot of the endpoint's share of the database's connections, waited
//     for slotWait at most;
//  6. the credential and the assertion's signature, then the limit per
//     client, which only a client that proved who it is can use up;
//  7. the claims, the jti and the governance gate, in the issuance's
//     transaction.
//
// Every refusal is an OAuth error in the core's own words (RFC 6749, section
// 5.2), with status 400, and repeats nothing that the client sent. The audit
// log tells why a verified client was refused.

const (
	// maxTokenRequestBytes bounds the body of a token request: an assertion
	// of agentid.MaxAssertionBytes, form-encoded, and the other parameters.
	maxTokenRequestBytes = 8 << 10
	// slotWait is how long a request waits for a slot on the database before
	// the endpoint answers 503.
	slotWait = 100 * time.Millisecond
	// busyRetryAfter is the Retry-After, in seconds, of a request that found
	// no slot.
	busyRetryAfter = 1
)

// TokenOptions are what the token endpoint needs from the rest of the core.
type TokenOptions struct {
	// Tokens issues the access tokens.
	Tokens *agentid.Tokens
	// Clock drives the rate limits and the wait for a slot.
	Clock clock.Clock
	// Addresses limits the requests of each client address, before
	// authentication; Clients those of each client that authenticated.
	Addresses, Clients *ratelimit.Limiter
	// Slots is how many requests may use the database at once: the
	// endpoint's share of the pool, so that a flood of token requests
	// leaves the connections that a halt needs.
	Slots   int
	Metrics *metrics.Tokens
	Logger  *slog.Logger
}

// tokenEndpoint serves the token endpoint.
type tokenEndpoint struct {
	tokens             *agentid.Tokens
	clk                clock.Clock
	addresses, clients *ratelimit.Limiter
	slots              chan struct{}
	metrics            *metrics.Tokens
	logger             *slog.Logger
}

// TokenHandler returns the token endpoint, which Handler serves at
// TokenPath.
func TokenHandler(opts TokenOptions) http.Handler {
	return &tokenEndpoint{
		tokens: opts.Tokens, clk: opts.Clock, addresses: opts.Addresses, clients: opts.Clients,
		slots: make(chan struct{}, max(1, opts.Slots)), metrics: opts.Metrics, logger: opts.Logger,
	}
}

// The OAuth errors of the endpoint, with the core's own description of each.
const (
	invalidRequest       = "invalid_request"
	invalidClient        = "invalid_client"
	invalidScope         = "invalid_scope"
	invalidTarget        = "invalid_target"
	unauthorizedClient   = "unauthorized_client"
	unsupportedGrantType = "unsupported_grant_type"
	// temporarilyUnavailable answers a request that the endpoint cannot take
	// now: over a rate limit, without a slot, or while the replica cannot
	// sign.
	temporarilyUnavailable = "temporarily_unavailable"
)

var descriptions = map[string]string{
	invalidRequest:         "the request is not a token request that the core accepts",
	invalidClient:          "the client could not be authenticated",
	invalidScope:           "the core issues no scope",
	invalidTarget:          "the core issues no token for this resource",
	unauthorizedClient:     "governance does not allow this client a token for this resource",
	unsupportedGrantType:   "the only grant type is client_credentials",
	temporarilyUnavailable: "the token endpoint cannot take this request now; retry later",
}

// tokenResponse is a successful response (RFC 6749, section 5.1).
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

func (e *tokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// No response of the endpoint is ever cached (RFC 6749, section 5.1).
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.ContentLength > maxTokenRequestBytes {
		e.refuse(w, http.StatusRequestEntityTooLarge, invalidRequest)
		return
	}
	if ok, wait := e.addresses.Allow(addressKey(r), e.clk.Now()); !ok {
		e.unavailable(w, http.StatusTooManyRequests, retrySeconds(wait), "rate_limited")
		return
	}
	if err := e.tokens.Available(); err != nil {
		e.unavailable(w, http.StatusServiceUnavailable, retryAfter, "unavailable")
		return
	}
	form, status := readForm(w, r)
	if status != 0 {
		e.refuse(w, status, invalidRequest)
		return
	}
	// A parameter without a value counts as omitted (RFC 6749, section 3.2).
	switch {
	case form.Get("grant_type") != "client_credentials":
		code := unsupportedGrantType
		if form.Get("grant_type") == "" {
			code = invalidRequest
		}
		e.refuse(w, http.StatusBadRequest, code)
		return
	case form.Get("client_assertion_type") != agentid.ClientAssertionType || form.Get("client_assertion") == "":
		e.refuse(w, http.StatusBadRequest, invalidClient)
		return
	case form.Get("scope") != "":
		e.refuse(w, http.StatusBadRequest, invalidScope)
		return
	case form.Get("resource") == "":
		e.refuse(w, http.StatusBadRequest, invalidRequest)
		return
	case !e.tokens.Serves(form.Get("resource")):
		e.refuse(w, http.StatusBadRequest, invalidTarget)
		return
	}
	resource := form.Get("resource")
	assertion, err := agentid.ParseAssertion(form.Get("client_assertion"))
	if id := form.Get("client_id"); err == nil && id != "" && id != assertion.ClientID.String() {
		err = errors.New("the client_id is not the assertion's issuer")
	}
	if err != nil {
		e.logger.DebugContext(r.Context(), "token endpoint: a client assertion was refused", "error", err.Error())
		e.refuse(w, http.StatusBadRequest, invalidClient)
		return
	}
	release, ok := e.slot(r.Context())
	if !ok {
		if r.Context().Err() == nil {
			e.unavailable(w, http.StatusServiceUnavailable, busyRetryAfter, "busy")
		}
		return
	}
	defer release()
	client, err := e.tokens.Authenticate(r.Context(), assertion)
	if err != nil {
		e.failed(w, r, err)
		return
	}
	if ok, wait := e.clients.Allow(client.ID.String(), e.clk.Now()); !ok {
		e.unavailable(w, http.StatusTooManyRequests, retrySeconds(wait), "rate_limited")
		return
	}
	token, err := e.tokens.Issue(r.Context(), client, resource)
	if err != nil {
		e.failed(w, r, err)
		return
	}
	e.metrics.Issued(client.Kind)
	w.Header().Set("Content-Type", "application/json")
	//nolint:gosec // G117: the response gives the client its access token (RFC 6749, section 5.1), never cached
	_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: token.AccessToken, TokenType: "Bearer", ExpiresIn: token.ExpiresIn})
}

// readForm reads the form of a token request: a body of form-encoded
// parameters, each given at most once (RFC 6749, section 3.2). It returns
// the status of a refusal, or 0.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, int) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		return nil, http.StatusBadRequest
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxTokenRequestBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, http.StatusRequestEntityTooLarge
	case err != nil:
		return nil, http.StatusBadRequest
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, http.StatusBadRequest
	}
	for _, values := range form {
		if len(values) > 1 {
			return nil, http.StatusBadRequest
		}
	}
	return form, 0
}

// slot takes a slot on the database, waiting slotWait at most, and returns
// the function that gives it back.
func (e *tokenEndpoint) slot(ctx context.Context) (release func(), ok bool) {
	select {
	case e.slots <- struct{}{}:
		return func() { <-e.slots }, true
	default:
	}
	timer := e.clk.NewTimer(slotWait)
	defer timer.Stop()
	select {
	case e.slots <- struct{}{}:
		return func() { <-e.slots }, true
	case <-timer.C():
	case <-ctx.Done():
	}
	return nil, false
}

// failed answers a request that the issuance refused, or that failed.
func (e *tokenEndpoint) failed(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, agentid.ErrInvalidClient):
		e.logger.DebugContext(r.Context(), "token endpoint: a client was refused", "error", err.Error())
		e.refuse(w, http.StatusBadRequest, invalidClient)
	case errors.Is(err, agentid.ErrUnauthorizedClient):
		e.refuse(w, http.StatusBadRequest, unauthorizedClient)
	case errors.Is(err, agentid.ErrKeysUnavailable):
		e.unavailable(w, http.StatusServiceUnavailable, retryAfter, "unavailable")
	case r.Context().Err() != nil:
		// The client went away: nothing to answer.
	default:
		e.logger.ErrorContext(r.Context(), "token endpoint: issuing a token failed", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "server_error", "the core could not issue a token")
	}
}

// refuse answers an OAuth error, and counts it.
func (e *tokenEndpoint) refuse(w http.ResponseWriter, status int, code string) {
	e.metrics.Refused(code)
	writeError(w, status, code, descriptions[code])
}

// unavailable answers a request that the endpoint cannot take now, with the
// Retry-After given, in seconds, and counts it for reason.
func (e *tokenEndpoint) unavailable(w http.ResponseWriter, status, retry int, reason string) {
	e.metrics.Refused(reason)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeError(w, status, temporarilyUnavailable, descriptions[temporarilyUnavailable])
}

// writeError writes an OAuth error response (RFC 6749, section 5.2).
func writeError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description})
}

// retrySeconds is a wait in whole seconds, at least one.
func retrySeconds(wait time.Duration) int {
	return max(1, int(math.Ceil(wait.Seconds())))
}

// addressKey returns the rate limit's key of a request's client address:
// that of the connection, and behind a proxy the proxy's (plan P1-12 adds
// trusted proxies).
func addressKey(r *http.Request) string {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ratelimit.AddressKey(ap.Addr())
	}
	return r.RemoteAddr
}
