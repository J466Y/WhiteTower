package rest

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
)

// A declaration of an agent's tooling carries what a tooling report does, and
// a report refuses a lone surrogate in any string. JSON lets a string hold
// the escape of one (\ud800), which Go's decoder replaces with U+FFFD, so
// the catalog would store a string other than the one declared: the body is
// checked before it is decoded (P1-16's progress notes of 2026-11-18).

// refuseLoneSurrogates refuses, with bad_request, a declaration of an agent's
// tooling whose body holds the escape of a lone surrogate, and hands every
// other request on as it came. The server bounds the body's size.
func refuseLoneSurrogates(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isDeclaration(r) {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			requestError(w, r, err)
			return
		}
		if loneSurrogateEscape(body) {
			problem.Write(w, r, problem.New(problem.BadRequest, "the body holds the escape of a lone surrogate, which a declaration cannot hold"))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

// isDeclaration reports whether a request declares an agent's tooling
// (declareAgentTooling).
func isDeclaration(r *http.Request) bool {
	rest, ok := strings.CutPrefix(r.URL.Path, BasePath+"/agents/")
	if !ok || r.Method != http.MethodPut {
		return false
	}
	id, ok := strings.CutSuffix(rest, "/declared-tooling")
	return ok && id != "" && !strings.Contains(id, "/")
}

// loneSurrogateEscape reports whether a JSON text holds, in one of its
// strings, the escape of a lone surrogate: one of \uD800 to \uDBFF not
// followed at once by the escape of one of \uDC00 to \uDFFF, or one of the
// latter alone. Outside strings it reads nothing, and a text that is not JSON
// is refused later, when it is decoded.
func loneSurrogateEscape(b []byte) bool {
	inString := false
	for i := 0; i < len(b); i++ {
		switch {
		case !inString:
			inString = b[i] == '"'
		case b[i] == '"':
			inString = false
		case b[i] == '\\' && i+1 < len(b) && b[i+1] != 'u':
			i++
		case b[i] == '\\':
			r, ok := hex4(b, i+2)
			switch {
			case !ok:
				i++
			case r >= 0xD800 && r <= 0xDBFF:
				low, ok := hex4(b, i+8)
				if i+7 >= len(b) || b[i+6] != '\\' || b[i+7] != 'u' || !ok || low < 0xDC00 || low > 0xDFFF {
					return true
				}
				i += 11
			case r >= 0xDC00 && r <= 0xDFFF:
				return true
			default:
				i += 5
			}
		}
	}
	return false
}

// hex4 returns the number that the four hexadecimal digits at b[at:] write.
func hex4(b []byte, at int) (rune, bool) {
	if at < 0 || at+4 > len(b) {
		return 0, false
	}
	var r rune
	for _, c := range b[at : at+4] {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}
