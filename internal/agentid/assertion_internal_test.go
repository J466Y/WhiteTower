package agentid

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// testIssuer is the issuer of the tests, and testClient the client that
// their assertions name.
const testIssuer = "https://core.example.com"

var testClient = uuid.MustParse("0193a0b2-7c3d-7e4f-8a5b-6c7d8e9f0a1b")

// unsigned makes a compact JWS of the header and the claims given, as JSON
// texts, with a signature that nothing verifies: ParseAssertion checks the
// form of an assertion before any key is read.
func unsigned(header, claims string) string {
	return b64([]byte(header)) + "." + b64([]byte(claims)) + "." + b64(make([]byte, 64))
}

// testKid has the form of a thumbprint.
var testKid = b64([]byte("0123456789abcdef0123456789abcdef"))

// headerWith is a protected header with the alg and the kid of an ES256
// assertion, and the members given after them.
func headerWith(members string) string {
	return `{"alg":"ES256","kid":"` + testKid + `"` + members + `}`
}

// clientClaims are the claims that name testClient as issuer and subject.
var clientClaims = fmt.Sprintf(`{"iss":%q,"sub":%q}`, testClient, testClient)

// Security test ST-26: an assertion whose protected header sets anything but
// alg, kid and typ, an algorithm other than ES256 and EdDSA, or the type of
// the core's access tokens, is refused before any key is read, and before
// go-jose parses an embedded key or certificate.
func TestAnAssertionsHeaderIsReadAgainstItsAllowList(t *testing.T) {
	known := literals(t, "assertion.go")
	refused := map[string]string{
		"the algorithm none":          unsigned(`{"alg":"none","kid":"`+testKid+`"}`, clientClaims),
		"none, with no signature":     b64([]byte(`{"alg":"none"}`)) + "." + b64([]byte(clientClaims)) + ".",
		"HS256":                       unsigned(`{"alg":"HS256","kid":"`+testKid+`"}`, clientClaims),
		"RS256":                       unsigned(`{"alg":"RS256","kid":"`+testKid+`"}`, clientClaims),
		"ES384":                       unsigned(`{"alg":"ES384","kid":"`+testKid+`"}`, clientClaims),
		"es256, in lower case":        unsigned(`{"alg":"es256","kid":"`+testKid+`"}`, clientClaims),
		"no alg":                      unsigned(`{"kid":"`+testKid+`"}`, clientClaims),
		"no kid":                      unsigned(`{"alg":"ES256"}`, clientClaims),
		"an empty kid":                unsigned(`{"alg":"ES256","kid":""}`, clientClaims),
		"a kid that is a name":        unsigned(`{"alg":"ES256","kid":"key-1"}`, clientClaims),
		"a kid that is a path":        unsigned(`{"alg":"ES256","kid":"../../../../dev/null"}`, clientClaims),
		"a kid with SQL":              unsigned(`{"alg":"ES256","kid":"`+testKid+`' OR '1'='1"}`, clientClaims),
		"a kid of 31 bytes":           unsigned(`{"alg":"ES256","kid":"`+b64(make([]byte, 31))+`"}`, clientClaims),
		"a kid with padding":          unsigned(`{"alg":"ES256","kid":"`+testKid+`="}`, clientClaims),
		"jku":                         unsigned(headerWith(`,"jku":"https://attacker.example/jwks"`), clientClaims),
		"jwk":                         unsigned(headerWith(`,"jwk":{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"}`), clientClaims),
		"x5u":                         unsigned(headerWith(`,"x5u":"https://attacker.example/cert"`), clientClaims),
		"x5c":                         unsigned(headerWith(`,"x5c":["MIIB"]`), clientClaims),
		"x5t#S256":                    unsigned(headerWith(`,"x5t#S256":"`+testKid+`"`), clientClaims),
		"crit":                        unsigned(headerWith(`,"crit":["exp"],"exp":1`), clientClaims),
		"b64":                         unsigned(headerWith(`,"b64":false,"crit":["b64"]`), clientClaims),
		"cty":                         unsigned(headerWith(`,"cty":"JWT"`), clientClaims),
		"zip":                         unsigned(headerWith(`,"zip":"DEF"`), clientClaims),
		"a member of no standard":     unsigned(headerWith(`,"x-tenant":"attacker"`), clientClaims),
		"the access tokens' typ":      unsigned(headerWith(`,"typ":"at+jwt"`), clientClaims),
		"the access tokens' long typ": unsigned(headerWith(`,"typ":"application/at+jwt"`), clientClaims),
		"another typ":                 unsigned(headerWith(`,"typ":"JOSE+JSON"`), clientClaims),
		"a null typ":                  unsigned(headerWith(`,"typ":null`), clientClaims),
		"a typ that is a number":      unsigned(headerWith(`,"typ":1`), clientClaims),
		"alg given twice":             unsigned(headerWith(`,"alg":"none"`), clientClaims),
		"none, then ES256":            unsigned(`{"alg":"none","kid":"`+testKid+`","alg":"ES256"}`, clientClaims),
		"kid given twice":             unsigned(headerWith(`,"kid":"`+b64(make([]byte, 32))+`"`), clientClaims),
		"an alg that is an array":     unsigned(`{"alg":["ES256"],"kid":"`+testKid+`"}`, clientClaims),
		"a header that is no object":  unsigned(`["ES256"]`, clientClaims),
		"a header followed by text":   unsigned(headerWith("")+` {}`, clientClaims),
		"a header with padding":       b64([]byte(headerWith(""))) + "==." + b64([]byte(clientClaims)) + "." + b64(make([]byte, 64)),
		"the JSON serialization": fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`,
			b64([]byte(headerWith(""))), b64([]byte(clientClaims)), b64(make([]byte, 64))),
		"two parts":   b64([]byte(headerWith(""))) + "." + b64([]byte(clientClaims)),
		"four parts":  unsigned(headerWith(""), clientClaims) + ".AAAA",
		"a JWE":       b64([]byte(`{"alg":"dir","enc":"A256GCM"}`)) + "..AAAA.AAAA.AAAA",
		"too long":    unsigned(headerWith(""), fmt.Sprintf(`{"iss":%q,"sub":%q,"pad":%q}`, testClient, testClient, strings.Repeat("a", 4<<10))),
		"empty":       "",
		"three dots":  "...",
		"not base64":  "!!!.!!!.!!!",
		"only header": b64([]byte(headerWith(""))) + "..",
	}
	for name, assertion := range refused {
		_, err := ParseAssertion(assertion)
		if !errors.Is(err, ErrInvalidClient) {
			t.Errorf("%s: %v, want an invalid client", name, err)
			continue
		}
		fixedText(t, name, err, ErrInvalidClient, known)
	}

	for name, header := range map[string]string{
		"no typ":                     headerWith(""),
		"typ JWT":                    headerWith(`,"typ":"JWT"`),
		"typ jwt":                    headerWith(`,"typ":"jwt"`),
		"typ application/jwt":        headerWith(`,"typ":"application/jwt"`),
		"the type of RFC 7523bis":    headerWith(`,"typ":"client-authentication+jwt"`),
		"its long form":              headerWith(`,"typ":"application/client-authentication+jwt"`),
		"EdDSA":                      `{"alg":"EdDSA","kid":"` + testKid + `"}`,
		"the members in other order": `{"typ":"JWT","kid":"` + testKid + `","alg":"ES256"}`,
	} {
		a, err := ParseAssertion(unsigned(header, clientClaims))
		if err != nil || a.ClientID != testClient || a.kid != testKid {
			t.Errorf("%s: %+v, %v", name, a, err)
		}
	}
}

// An assertion names its client as its issuer and its subject, by the
// client's ID in its canonical form; anything else is refused before the
// database is read.
func TestAnAssertionNamesItsClientAsItsIssuerAndItsSubject(t *testing.T) {
	known := literals(t, "assertion.go")
	other := uuid.MustParse("0193a0b2-7c3d-7e4f-8a5b-6c7d8e9f0a1c")
	for name, claims := range map[string]string{
		"iss and sub differ":        fmt.Sprintf(`{"iss":%q,"sub":%q}`, testClient, other),
		"no sub":                    fmt.Sprintf(`{"iss":%q}`, testClient),
		"no iss":                    fmt.Sprintf(`{"sub":%q}`, testClient),
		"iss and sub null":          `{"iss":null,"sub":null}`,
		"empty iss and sub":         `{"iss":"","sub":""}`,
		"iss and sub numbers":       `{"iss":1,"sub":1}`,
		"an ID in upper case":       fmt.Sprintf(`{"iss":%q,"sub":%q}`, strings.ToUpper(testClient.String()), strings.ToUpper(testClient.String())),
		"an ID as a URN":            fmt.Sprintf(`{"iss":"urn:uuid:%s","sub":"urn:uuid:%s"}`, testClient, testClient),
		"an ID in braces":           fmt.Sprintf(`{"iss":"{%s}","sub":"{%s}"}`, testClient, testClient),
		"an ID without hyphens":     fmt.Sprintf(`{"iss":%q,"sub":%q}`, strings.ReplaceAll(testClient.String(), "-", ""), strings.ReplaceAll(testClient.String(), "-", "")),
		"a slug":                    `{"iss":"invoice-triage","sub":"invoice-triage"}`,
		"iss given twice":           fmt.Sprintf(`{"iss":%q,"sub":%q,"iss":%q}`, testClient, testClient, other),
		"sub given twice":           fmt.Sprintf(`{"iss":%q,"sub":%q,"sub":%q}`, other, other, testClient),
		"claims that are an array":  `[]`,
		"claims that are null":      `null`,
		"claims followed by text":   clientClaims + `{}`,
		"claims that are not JSON":  `iss=` + testClient.String(),
		"claims with a broken name": `{"iss":` + strconv.Quote(testClient.String()) + `,"sub"` + strconv.Quote(testClient.String()) + `}`,
	} {
		_, err := ParseAssertion(unsigned(headerWith(""), claims))
		if !errors.Is(err, ErrInvalidClient) {
			t.Errorf("%s: %v, want an invalid client", name, err)
			continue
		}
		fixedText(t, name, err, ErrInvalidClient, known)
	}
}

// claimsOf reads a claims set, as the core reads the payload of a verified
// assertion.
func claimsOf(t *testing.T, text string) claims {
	t.Helper()
	members, err := objectMembers([]byte(text))
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return members
}

// The plan's step 4 and the review's decision on question 7: the claims of a
// verified assertion are checked against the core's clock, and each refusal
// has the reason that the audit log records. The jti and the expiry are
// returned when they are valid, for the replay cache.
func TestTheClaimsOfAVerifiedAssertionAreChecked(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }
	claimed := func(members string) string {
		return fmt.Sprintf(`{"iss":%q,"sub":%q,"aud":%q%s}`, testClient, testClient, testIssuer, members)
	}
	valid := fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(0), at(2*time.Minute))
	for name, tt := range map[string]struct {
		claims, reason, jti string
	}{
		"valid":                       {claimed(valid), "", "a-1"},
		"valid, with nbf":             {claimed(valid + fmt.Sprintf(`,"nbf":%d`, at(0))), "", "a-1"},
		"valid, with fractions":       {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d.5,"exp":%d.25`, at(0), at(time.Minute))), "", "a-1"},
		"valid, with other claims":    {claimed(valid + `,"scope":"admin","client_id":"x","wt_env":"production"`), "", "a-1"},
		"valid, issued within skew":   {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(time.Minute), at(2*time.Minute))), "", "a-1"},
		"no jti":                      {claimed(fmt.Sprintf(`,"iat":%d,"exp":%d`, at(0), at(time.Minute))), "claims", ""},
		"an empty jti":                {claimed(fmt.Sprintf(`,"jti":"","iat":%d,"exp":%d`, at(0), at(time.Minute))), "claims", ""},
		"a jti of 256 characters":     {claimed(fmt.Sprintf(`,"jti":%q,"iat":%d,"exp":%d`, strings.Repeat("j", 256), at(0), at(time.Minute))), "claims", ""},
		"a jti with a space":          {claimed(fmt.Sprintf(`,"jti":"a 1","iat":%d,"exp":%d`, at(0), at(time.Minute))), "claims", ""},
		"a jti that is not ASCII":     {claimed(fmt.Sprintf(`,"jti":"aé","iat":%d,"exp":%d`, at(0), at(time.Minute))), "claims", ""},
		"a jti that is a number":      {claimed(fmt.Sprintf(`,"jti":1,"iat":%d,"exp":%d`, at(0), at(time.Minute))), "claims", ""},
		"no exp":                      {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d`, at(0))), "claims", "a-1"},
		"an exp that is a string":     {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":"%d"`, at(0), at(time.Minute))), "claims", "a-1"},
		"a negative exp":              {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":-1`, at(0))), "claims", "a-1"},
		"an exp beyond the year 9999": {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":1e300`, at(0))), "claims", "a-1"},
		"a null exp":                  {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":null`, at(0))), "claims", "a-1"},
		"no iat":                      {claimed(fmt.Sprintf(`,"jti":"a-1","exp":%d`, at(time.Minute))), "claims", "a-1"},
		"an nbf that is a string":     {claimed(valid + `,"nbf":"now"`), "claims", "a-1"},
		"act":                         {claimed(valid + `,"act":{"sub":"someone"}`), "claims", "a-1"},
		"may_act":                     {claimed(valid + `,"may_act":{"sub":"someone"}`), "claims", "a-1"},
		"no aud": {fmt.Sprintf(`{"iss":%q,"sub":%q,"jti":"a-1","iat":%d,"exp":%d}`, testClient, testClient,
			at(0), at(time.Minute)), "claims", "a-1"},
		"an aud that is an array": {fmt.Sprintf(`{"iss":%q,"sub":%q,"aud":[%q],"jti":"a-1","iat":%d,"exp":%d}`, testClient, testClient,
			testIssuer, at(0), at(time.Minute)), "audience", "a-1"},
		"the token endpoint as aud": {fmt.Sprintf(`{"iss":%q,"sub":%q,"aud":%q,"jti":"a-1","iat":%d,"exp":%d}`, testClient, testClient,
			testIssuer+"/oauth2/token", at(0), at(time.Minute)), "audience", "a-1"},
		"another aud": {fmt.Sprintf(`{"iss":%q,"sub":%q,"aud":"https://other.example.com","jti":"a-1","iat":%d,"exp":%d}`, testClient, testClient,
			at(0), at(time.Minute)), "audience", "a-1"},
		"an exp that is now":            {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(-time.Minute), at(0))), "expired", "a-1"},
		"an exp that passed":            {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(-2*time.Minute), at(-time.Second))), "expired", "a-1"},
		"an exp before its iat":         {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(time.Minute), at(30*time.Second))), "lifetime", "a-1"},
		"an exp that is its iat":        {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(time.Minute), at(time.Minute))), "lifetime", "a-1"},
		"a lifetime over five minutes":  {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(0), at(5*time.Minute+time.Second))), "lifetime", "a-1"},
		"an exp too far ahead":          {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(90*time.Second), at(6*time.Minute+30*time.Second))), "lifetime", "a-1"},
		"an iat beyond the skew":        {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(61*time.Second), at(2*time.Minute))), "clock_skew", "a-1"},
		"an nbf beyond the skew":        {claimed(valid + fmt.Sprintf(`,"nbf":%d`, at(61*time.Second))), "clock_skew", "a-1"},
		"an iat long ago, still valid":  {claimed(fmt.Sprintf(`,"jti":"a-1","iat":%d,"exp":%d`, at(-4*time.Minute), at(time.Minute))), "", "a-1"},
		"a jti of 255 printable chars":  {claimed(fmt.Sprintf(`,"jti":%q,"iat":%d,"exp":%d`, strings.Repeat("~", 255), at(0), at(time.Minute))), "", strings.Repeat("~", 255)},
		"a jti that the client escaped": {claimed(fmt.Sprintf(`,"jti":"a\u002d1","iat":%d,"exp":%d`, at(0), at(time.Minute))), "", "a-1"},
	} {
		reason, jti, exp := checkAssertion(claimsOf(t, tt.claims), testIssuer, now)
		if reason != tt.reason || jti != tt.jti {
			t.Errorf("%s: reason %q and jti %q, want %q and %q", name, reason, jti, tt.reason, tt.jti)
		}
		if tt.reason == "" && !exp.After(now) {
			t.Errorf("%s: the expiry %v kept for the replay cache has passed", name, exp)
		}
	}
}

// fixedText fails the test unless the refusal err, which wraps base, says
// nothing but one of the string literals given: a refusal carries the core's
// own words only, and repeats nothing that the client sent.
func fixedText(t testing.TB, name string, err, base error, known map[string]bool) {
	t.Helper()
	detail, ok := strings.CutPrefix(err.Error(), base.Error()+": ")
	if !ok || !known[detail] {
		t.Errorf("%s: the refusal %q is not a fixed text of the core", name, err)
	}
}

// literals returns the string literals of the files given.
func literals(t testing.TB, files ...string) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				found[s] = true
			}
			return true
		})
	}
	return found
}
