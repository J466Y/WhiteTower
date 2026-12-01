package rest

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestALoneSurrogatesEscapeIsFound(t *testing.T) {
	for _, tt := range []struct {
		text string
		lone bool
	}{
		{`{"name":"plain"}`, false},
		{`{"name":"\ud83d\ude00"}`, false},
		{`{"name":"\uD83D\uDE00 and \u00e9"}`, false},
		{`{"name":"😀"}`, false},
		{`{"name":"\\ud800"}`, false},
		{`{"\ud800":1}`, true},
		{`{"name":"\ud800"}`, true},
		{`{"name":"\ud800x"}`, true},
		{`{"name":"\ud800A"}`, true},
		{`{"name":"\ud800\ud800"}`, true},
		{`{"name":"\udc00"}`, true},
		{`{"name":"\ude00\ud83d"}`, true},
		{`["\ud83d\ude00","\udfff"]`, true},
		{`{"name":"\u12`, false},
		{`\ud800`, false},
	} {
		if got := loneSurrogateEscape([]byte(tt.text)); got != tt.lone {
			t.Errorf("%s: got %v, want %v", tt.text, got, tt.lone)
		}
	}
}

func TestOnlyADeclarationIsChecked(t *testing.T) {
	for _, tt := range []struct {
		method, path string
		checked      bool
	}{
		{"PUT", BasePath + "/agents/0192f2c4-8d1e-7c3a-9b2f-5e1d2c3b4a80/declared-tooling", true},
		{"GET", BasePath + "/agents/0192f2c4-8d1e-7c3a-9b2f-5e1d2c3b4a80/declared-tooling", false},
		{"PUT", BasePath + "/agents//declared-tooling", false},
		{"PUT", BasePath + "/agents/a/b/declared-tooling", false},
		{"POST", BasePath + "/agents/0192f2c4-8d1e-7c3a-9b2f-5e1d2c3b4a80/tooling-requests", false},
	} {
		if got := isDeclaration(httptest.NewRequest(tt.method, tt.path, nil)); got != tt.checked {
			t.Errorf("%s %s: got %v, want %v", tt.method, tt.path, got, tt.checked)
		}
	}
}

// Go's decoder replaces the escape of a lone surrogate with U+FFFD: whatever
// valid JSON the fuzzer makes, the check finds exactly the texts whose
// decoding replaces an escape, besides those that hold U+FFFD already, its
// escape, or bytes that are not UTF-8.
func FuzzLoneSurrogateEscapes(f *testing.F) {
	for _, seed := range []string{
		`{"name":"\ud83d\ude00"}`, `{"name":"\ud800"}`, `["\udc00"]`, `{"\\ud800":"\\"}`, `"\ufffd"`, `"A\ud83d"`, `[1,"x",null]`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		lone := loneSurrogateEscape(text)
		var v any
		dec := json.NewDecoder(bytes.NewReader(text))
		dec.UseNumber()
		if !json.Valid(text) || dec.Decode(&v) != nil {
			return
		}
		replaced := holdsReplacement(v)
		explained := bytes.ContainsRune(text, utf8.RuneError) || bytes.Contains(bytes.ToLower(text), []byte(`\ufffd`)) || !utf8.Valid(text)
		switch {
		case lone && !replaced:
			t.Fatalf("an escape found that decoding does not replace: %q", text)
		case !lone && replaced && !explained:
			t.Fatalf("decoding replaced an escape that the check did not find: %q", text)
		}
	})
}

// holdsReplacement reports whether a decoded JSON value holds U+FFFD in one
// of its strings or member names.
func holdsReplacement(v any) bool {
	switch v := v.(type) {
	case string:
		return strings.ContainsRune(v, utf8.RuneError)
	case []any:
		for _, e := range v {
			if holdsReplacement(e) {
				return true
			}
		}
	case map[string]any:
		for k, e := range v {
			if strings.ContainsRune(k, utf8.RuneError) || holdsReplacement(e) {
				return true
			}
		}
	}
	return false
}
