package inventory

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// Whatever the label and the text of a filter hold, its checks refuse it or
// pass it, and a filter that passes holds only what PostgreSQL takes: a label
// whose key has the syntax of label keys and whose value is UTF-8 text
// without NUL, of at most 255 characters, and a pattern of UTF-8 text without
// NUL that finds the text anywhere.
func FuzzAgentFilter(f *testing.F) {
	for _, seed := range [][2]string{
		{"team=finance", "invoice"}, {"team", ""}, {"Team=x", `%_\`}, {"a=b=c", "  "}, {"k=\x00", "\xff"}, {"=v", "é"},
	} {
		f.Add(seed[0], seed[1])
	}
	operator := auth.Principal{Roles: []string{"operator"}}
	f.Fuzz(func(t *testing.T, label, text string) {
		q, err := AgentFilter{Labels: []string{label}, Text: text}.query(operator)
		if err != nil {
			var r *Refusal
			if !errors.As(err, &r) || r.Kind != Invalid {
				t.Fatalf("%q, %q: %v, want an Invalid refusal", label, text, err)
			}
			return
		}
		var labels map[string]string
		if err := json.Unmarshal(q.params.Labels, &labels); err != nil || len(labels) != 1 {
			t.Fatalf("%q: the labels %s, %v", label, q.params.Labels, err)
		}
		for k, v := range labels {
			if !labelKeyPattern.MatchString(k) || !utf8.ValidString(v) || strings.ContainsRune(v, 0) || utf8.RuneCountInString(v) > maxLabelValue {
				t.Errorf("%q passed as the label %q=%q", label, k, v)
			}
		}
		if p := q.params.Pattern; p != nil {
			if !utf8.ValidString(*p) || strings.ContainsRune(*p, 0) || !strings.HasPrefix(*p, "%") || !strings.HasSuffix(*p, "%") {
				t.Errorf("%q passed as the pattern %q", text, *p)
			}
		}
	})
}
