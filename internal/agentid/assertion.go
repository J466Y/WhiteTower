package agentid

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

// The client assertions of the token endpoint (plan P1-05, step 4; RFC
// 7523; contracts, section 4.2): a JWT that an agent or a module signs with
// the private half of one of its credentials, which its kid names. Each part
// is checked as soon as it can be, and the cheap checks first, so that a
// flood of forged assertions costs no database read (the review's decision
// on the order of the checks):
//
//  1. ParseAssertion, before the database: the size, the protected header
//     against its allow-list, the parse with the allow-list of algorithms,
//     and the issuer and the subject, read before they are verified;
//  2. Tokens.Authenticate: one indexed read of the credential, then the
//     signature with its key, whose algorithm the credential fixes;
//  3. Tokens.Issue, once the client is within its rate: the claims, then
//     the jti and the gate, in the issuance transaction.

const (
	// MaxAssertionBytes bounds a client assertion: one signed with an ES256
	// or an EdDSA key takes a few hundred bytes.
	MaxAssertionBytes = 4 << 10
	// ClientAssertionType is the only client_assertion_type accepted (RFC
	// 7523, section 2.2).
	ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// maxAssertionLifetime bounds how long after its iat, and how far ahead
	// of the core's clock, an assertion may expire.
	maxAssertionLifetime = 5 * time.Minute
)

// assertionAlgorithms are the algorithms of the keys that agents and
// modules register: go-jose refuses any other.
var assertionAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA}

// assertionTypes are the values of typ that an assertion may carry, besides
// none: never at+jwt, the type of the core's access tokens.
var assertionTypes = []string{"JWT", "client-authentication+jwt"}

// ErrInvalidClient is a client that could not be authenticated: its
// assertion was refused, or names no credential of the client. The token
// endpoint answers invalid_client, whatever the reason (RFC 6749, section
// 5.2).
var ErrInvalidClient = errors.New("the client could not be authenticated")

// invalidClient refuses a client for a reason of the core's own words, which
// only the server's log may tell.
func invalidClient(reason string) error { return fmt.Errorf("%w: %s", ErrInvalidClient, reason) }

// Assertion is a client assertion whose form ParseAssertion accepted. Nothing
// of it is verified yet.
type Assertion struct {
	// ClientID is the client that the assertion names as its issuer and its
	// subject: an agent's ID or a module's.
	ClientID uuid.UUID
	kid      string
	alg      string
	jws      *jose.JSONWebSignature
}

// ParseAssertion checks what can be checked of a client assertion before the
// database is read. Every refusal wraps ErrInvalidClient.
func ParseAssertion(compact string) (*Assertion, error) {
	if len(compact) > MaxAssertionBytes {
		return nil, invalidClient("the assertion is too long")
	}
	h, err := readHeader(compact)
	switch {
	case err != nil:
		return nil, invalidClient("the assertion's protected header is not one of the form accepted")
	case !slices.Contains(assertionAlgorithms, jose.SignatureAlgorithm(h.alg)):
		return nil, invalidClient("the assertion's alg is not ES256 or EdDSA")
	case !isThumbprint(h.kid):
		return nil, invalidClient("the assertion's kid is not a thumbprint")
	case h.typ != "" && !slices.ContainsFunc(assertionTypes, func(t string) bool { return mediaType(h.typ, t) }):
		return nil, invalidClient("the assertion's typ is not one accepted")
	}
	jws, err := jose.ParseSignedCompact(compact, assertionAlgorithms)
	if err != nil {
		return nil, invalidClient("the assertion is not a JWS that go-jose accepts")
	}
	members, err := objectMembers(jws.UnsafePayloadWithoutVerification())
	if err != nil {
		return nil, invalidClient("the assertion's claims are not a JSON object of the form accepted")
	}
	c := claims(members)
	iss, issGiven := c.str("iss")
	sub, subGiven := c.str("sub")
	if !issGiven || !subGiven || iss != sub {
		return nil, invalidClient("the assertion's iss and sub are not the same string")
	}
	id, ok := canonicalUUID(iss)
	if !ok {
		return nil, invalidClient("the assertion's iss is not a client ID")
	}
	return &Assertion{ClientID: id, kid: h.kid, alg: h.alg, jws: jws}, nil
}

// checkAssertion checks the claims of a verified assertion, at now on the
// core's clock, for the issuer given. It returns the reason of a refusal, as
// whitetower.access_token.refused.v1 records it, or none; and the jti, when
// it has a valid one, and the expiry, which the replay cache keeps.
func checkAssertion(c claims, issuer string, now time.Time) (reason, jti string, exp time.Time) {
	jti, jtiGiven := c.str("jti")
	if !jtiGiven || !validJTI(jti) {
		jti = ""
	}
	exp, expGiven := c.date("exp")
	iat, iatGiven := c.date("iat")
	nbf, nbfValid := c.date("nbf")
	switch {
	case jti == "" || !expGiven || !iatGiven || (c.has("nbf") && !nbfValid) || !c.has("aud"),
		c.has("act"), c.has("may_act"):
		return "claims", jti, exp
	}
	if aud, ok := c.str("aud"); !ok || aud != issuer {
		return "audience", jti, exp
	}
	switch {
	case !now.Before(exp):
		return "expired", jti, exp
	case !exp.After(iat), exp.Sub(iat) > maxAssertionLifetime, exp.Sub(now) > maxAssertionLifetime+clockSkew:
		return "lifetime", jti, exp
	case iat.Sub(now) > clockSkew, nbfValid && nbf.Sub(now) > clockSkew:
		return "clock_skew", jti, exp
	}
	return "", jti, exp
}

// validJTI reports whether a jti is one that the replay cache keeps:
// printable ASCII, from 1 to 255 characters.
func validJTI(jti string) bool {
	if len(jti) < 1 || len(jti) > 255 {
		return false
	}
	for i := range len(jti) {
		if jti[i] < '!' || jti[i] > '~' {
			return false
		}
	}
	return true
}
