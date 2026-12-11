package agentid

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

// What the client assertions and the access tokens share (plan P1-05,
// steps 4 and 6): both are compact JWS, and each is read twice. First the
// core reads the protected header itself, against an allow-list of its
// members, before go-jose parses anything: go-jose would otherwise parse an
// embedded JWK or a certificate chain before the client is authenticated,
// and resolve a member given twice as its JSON decoder does. Then go-jose
// parses the JWS with an allow-list of algorithms, and verifies its
// signature with the key that the kid names, whose type fixes the algorithm.

// header is a protected header that its allow-list accepted.
type header struct {
	alg, kid, typ string
}

// errMalformed is an input that is not a compact JWS of the form accepted.
var errMalformed = errors.New("not a compact JWS of the form accepted")

// readHeader reads the protected header of a compact JWS: an object whose
// members are alg, kid and typ, each a string given at most once, and no
// other. A header that sets jku, jwk, x5u, x5c, crit or any other member is
// refused, whatever its value.
func readHeader(compact string) (header, error) {
	if strings.Count(compact, ".") != 2 {
		return header{}, errMalformed
	}
	encoded, _, _ := strings.Cut(compact, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return header{}, errMalformed
	}
	members, err := objectMembers(raw)
	if err != nil {
		return header{}, err
	}
	var h header
	for name, value := range members {
		var field *string
		switch name {
		case "alg":
			field = &h.alg
		case "kid":
			field = &h.kid
		case "typ":
			field = &h.typ
		default:
			return header{}, errMalformed
		}
		if !isString(value) || json.Unmarshal(value, field) != nil {
			return header{}, errMalformed
		}
	}
	return h, nil
}

// objectMembers reads a JSON object and returns its members, undecoded. It
// refuses anything else: a member given twice, after its name is decoded,
// and text after the object.
func objectMembers(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errMalformed
	}
	members := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errMalformed
		}
		name, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, errMalformed
		}
		if _, given := members[name]; given {
			return nil, errMalformed
		}
		members[name] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errMalformed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errMalformed
	}
	return members, nil
}

// claims are the members of a JWT's claims set, as objectMembers read them.
type claims map[string]json.RawMessage

// str returns a claim that must be a string, and whether it is one.
func (c claims) str(name string) (string, bool) {
	raw, given := c[name]
	if !given || !isString(raw) {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// isString reports whether a JSON value is a string: json.Unmarshal would
// read null as an empty string.
func isString(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '"' }

// date returns a claim that must be a NumericDate (RFC 7519, section 2): a
// JSON number of seconds since the epoch, not negative and before the year
// 10000, and whether it is one. A fraction of a second is dropped.
func (c claims) date(name string) (time.Time, bool) {
	raw, given := c[name]
	if !given || len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return time.Time{}, false
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err != nil || n > maxDate {
		return time.Time{}, false
	}
	return time.Unix(int64(n), 0), true
}

// maxDate bounds a NumericDate: the year 9999, far beyond any expiry the
// core accepts, and well within what time.Time and float64 hold exactly.
const maxDate = 253402300799

// has reports whether a claim is given, whatever its value.
func (c claims) has(name string) bool {
	_, given := c[name]
	return given
}

// canonicalUUID parses a UUID in its canonical form, in lowercase, as the
// core writes the IDs of agents and modules.
func canonicalUUID(s string) (uuid.UUID, bool) {
	id, err := uuid.Parse(s)
	if err != nil || id.String() != s {
		return uuid.Nil, false
	}
	return id, true
}

// isThumbprint reports whether s has the form of an RFC 7638 thumbprint
// with SHA-256: 32 bytes in base64url without padding, as the core names
// every key.
func isThumbprint(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

// mediaType reports whether typ names the media type given, in the forms
// that RFC 7515, section 4.1.9, allows: without its application/ prefix or
// with it, in any case.
func mediaType(typ, name string) bool {
	return strings.EqualFold(typ, name) || strings.EqualFold(typ, "application/"+name)
}
