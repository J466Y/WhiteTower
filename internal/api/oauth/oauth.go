// Package oauth serves the OAuth 2.0 endpoints of the machine listener (plan
// P1-05, steps 2 and 4): the token endpoint, which issues access tokens to
// agents and modules; the JWKS of the keys that sign them, which the console
// listener serves too, for verifiers; and the authorization server's
// metadata (RFC 8414), from which a standard OAuth client configures itself.
package oauth

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/J466Y/WhiteTower/internal/agentid"
)

// The paths of the endpoints. The metadata is at the well-known URI that RFC
// 8414 derives from the issuer, which has no path.
const (
	JWKSPath     = "/.well-known/jwks.json"
	MetadataPath = "/.well-known/oauth-authorization-server"
	TokenPath    = "/oauth2/token" //nolint:gosec // G101: the token endpoint's path, which holds no credential
)

// retryAfter is how long a verifier waits before it asks again for keys
// that were unavailable: a replica reads its keys every 10 seconds.
const retryAfter = 10

// Keys are the token keys of the replica, which *agentid.KeySet holds.
type Keys interface {
	// JWKS returns the keys that verify access tokens, or an error while
	// the replica cannot answer for them.
	JWKS() (agentid.JWKS, error)
}

// metadata is the authorization server's metadata (RFC 8414, section 2).
type metadata struct {
	Issuer        string   `json:"issuer"`
	TokenEndpoint string   `json:"token_endpoint"`
	JWKSURI       string   `json:"jwks_uri"`
	GrantTypes    []string `json:"grant_types_supported"`
	AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
	// AuthAlgorithms are those of the keys that agents and modules
	// register.
	AuthAlgorithms []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	// ResponseTypes is required, and empty: the core has no authorization
	// endpoint.
	ResponseTypes []string `json:"response_types_supported"`
}

// Handler serves the token endpoint given, built with TokenHandler, the JWKS
// and the metadata of the issuer given, the machine listener's URL as agents
// and modules reach it.
func Handler(issuer string, keys Keys, token http.Handler) http.Handler {
	// A struct of strings always encodes.
	body, _ := json.Marshal(metadata{
		Issuer:         issuer,
		TokenEndpoint:  issuer + TokenPath,
		JWKSURI:        issuer + JWKSPath,
		GrantTypes:     []string{"client_credentials"},
		AuthMethods:    []string{"private_key_jwt"},
		AuthAlgorithms: []string{"ES256", "EdDSA"},
		ResponseTypes:  []string{},
	})
	mux := http.NewServeMux()
	mux.Handle("POST "+TokenPath, token)
	mux.Handle("GET "+JWKSPath, JWKSHandler(keys))
	mux.HandleFunc("GET "+MetadataPath, func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", cacheControl())
		_, _ = w.Write(body)
	})
	return mux
}

// JWKSHandler serves the JWKS alone, at JWKSPath. A verifier may keep it for
// agentid.JWKSMaxAge, and asks again with its ETag. While the replica cannot
// answer for its keys, it answers 503, which no verifier keeps, so that a
// verifier keeps the keys it has rather than replace them with an
// incomplete set.
func JWKSHandler(keys Keys) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+JWKSPath, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		doc, err := keys.JWKS()
		if err != nil {
			h.Set("Content-Type", "text/plain; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			h.Set("Retry-After", strconv.Itoa(retryAfter))
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "the token keys are unavailable; retry later\n")
			return
		}
		h.Set("Cache-Control", cacheControl())
		h.Set("ETag", doc.ETag)
		if matches(r.Header.Get("If-None-Match"), doc.ETag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h.Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(doc.Body)
	})
	return mux
}

// cacheControl lets any cache keep a response for agentid.JWKSMaxAge.
func cacheControl() string {
	return "public, max-age=" + strconv.Itoa(int(agentid.JWKSMaxAge.Seconds()))
}

// matches reports whether an If-None-Match header names etag, by the weak
// comparison of RFC 9110, section 13.1.2.
func matches(header, etag string) bool {
	for tag := range strings.SplitSeq(header, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "*" || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}
