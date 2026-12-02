package tooling_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"unicode/utf16"

	"github.com/J466Y/WhiteTower/internal/platform/canonical"
	"github.com/J466Y/WhiteTower/internal/tooling"
)

// get returns the value of an object's member, which it must have.
func get(t *testing.T, obj canonical.Object, name string) any {
	t.Helper()
	for _, m := range obj {
		if m.Name.String() == name {
			return m.Value
		}
	}
	t.Fatalf("no member %s", name)
	return nil
}

// has reports whether an object has a member.
func has(obj canonical.Object, name string) bool {
	return slices.ContainsFunc(obj, func(m canonical.Member) bool { return m.Name.String() == name })
}

// rawJSON writes a value that canonical.Parse returned back as JSON text, as
// an enforcement point would send it: members in their order, a name that
// repeats repeated, a lone surrogate as its escape and every number as it
// was written.
func rawJSON(v any) []byte {
	var b bytes.Buffer
	var write func(any)
	str := func(s canonical.String) {
		b.WriteByte('"')
		for _, u := range s {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
		b.WriteByte('"')
	}
	write = func(v any) {
		switch v := v.(type) {
		case nil:
			b.WriteString("null")
		case bool:
			fmt.Fprint(&b, v)
		case canonical.Number:
			b.WriteString(string(v))
		case canonical.String:
			str(v)
		case []any:
			b.WriteByte('[')
			for i, item := range v {
				if i > 0 {
					b.WriteByte(',')
				}
				write(item)
			}
			b.WriteByte(']')
		case canonical.Object:
			b.WriteByte('{')
			for i, m := range v {
				if i > 0 {
					b.WriteByte(',')
				}
				str(m.Name)
				b.WriteByte(':')
				write(m.Value)
			}
			b.WriteByte('}')
		}
	}
	write(v)
	return b.Bytes()
}

// goString returns a string of JSON as a Go string, which a protobuf string
// of ReportDefinitions is, and false when it holds a lone surrogate, which
// none can.
func goString(v any) (*string, bool) {
	switch v := v.(type) {
	case nil:
		return nil, true
	case canonical.String:
		if v.HasLoneSurrogate() {
			return nil, false
		}
		s := string(utf16.Decode(v))
		return &s, true
	}
	return nil, false
}

// The core recomputes the definitions of tooling.json from the members that
// ReportDefinitions carries, and gets each hash and canonical JSON that the
// vectors give, integers beyond 2^53 written exactly, or no hash where they
// give none. The vectors that ReportDefinitions cannot carry are passed
// over: a member name that repeats in the JSON-RPC message, a member that
// the hash covers given twice in a tool, and a lone surrogate in a string
// member, which a protobuf string cannot hold.
func TestReportedDefinitionsFollowTheVectors(t *testing.T) {
	raw, err := os.ReadFile("../../test/conformance/vectors/tooling.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := canonical.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	checked, refused := 0, 0
	for _, v := range get(t, doc.(canonical.Object), "definitions").([]any) {
		vector := v.(canonical.Object)
		id := get(t, vector, "id").(canonical.String).String()
		expected, ok := get(t, vector, "definitions").([]any)
		if !ok {
			continue
		}
		var tools []canonical.Object
		switch get(t, vector, "kind").(canonical.String).String() {
		case "function":
			tool := canonical.Object{{Name: utf16.Encode([]rune("name")), Value: get(t, vector, "name")}}
			switch {
			case has(vector, "input_schema"):
				tool = append(tool, canonical.Member{Name: utf16.Encode([]rune("inputSchema")), Value: get(t, vector, "input_schema")})
			case has(vector, "input_schema_text"):
				schema, err := canonical.Parse([]byte(get(t, vector, "input_schema_text").(canonical.String).String()))
				if err != nil {
					t.Fatalf("%s: %v", id, err)
				}
				tool = append(tool, canonical.Member{Name: utf16.Encode([]rune("inputSchema")), Value: schema})
			}
			tools = []canonical.Object{tool}
		default:
			message := any(nil)
			if has(vector, "message") {
				message = get(t, vector, "message")
			} else if message, err = canonical.Parse([]byte(get(t, vector, "message_text").(canonical.String).String())); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			result := get(t, message.(canonical.Object), "result").(canonical.Object)
			for _, tool := range get(t, result, "tools").([]any) {
				tools = append(tools, tool.(canonical.Object))
			}
		}
		for i, tool := range tools {
			members := map[string][]any{}
			for _, m := range tool {
				members[m.Name.String()] = append(members[m.Name.String()], m.Value)
			}
			if slices.ContainsFunc([]string{"name", "title", "description", "inputSchema", "outputSchema", "annotations"},
				func(n string) bool { return len(members[n]) > 1 }) {
				continue
			}
			one := func(name string) any {
				if len(members[name]) == 0 {
					return nil
				}
				return members[name][0]
			}
			name, okName := goString(one("name"))
			title, okTitle := goString(one("title"))
			description, okDescription := goString(one("description"))
			if !okName || !okTitle || !okDescription || name == nil {
				continue
			}
			text := func(member string) []byte {
				if len(members[member]) == 0 {
					return nil
				}
				return rawJSON(members[member][0])
			}
			got, err := tooling.ReportedDefinition(*name, title, description, text("inputSchema"), text("outputSchema"), text("annotations"))
			want := expected[i]
			if want == nil {
				if !errors.Is(err, canonical.ErrNoCanonicalJSON) {
					t.Errorf("%s, tool %d: got %v, %v, want no hash", id, i, got, err)
				}
				refused++
				continue
			}
			wantJSON := get(t, want.(canonical.Object), "canonical_json").(canonical.String).String()
			wantSHA := get(t, want.(canonical.Object), "sha256").(canonical.String).String()
			if err != nil || string(got.CanonicalJSON) != wantJSON || got.SHA256 != wantSHA {
				t.Errorf("%s, tool %d: got %v, want %s (%s)", id, i, err, wantJSON, wantSHA)
				continue
			}
			checked++
		}
	}
	if checked < 10 || refused < 3 {
		t.Fatalf("%d definitions checked and %d without a hash: the vectors were not read", checked, refused)
	}
}

// The definitions that ReportDefinitions carries are untrusted text: whatever
// they hold, the core recomputes a hash or refuses them, and the canonical
// JSON it stores is a fixed point, so that every stored hash can be
// recomputed from the stored bytes.
func FuzzReportedDefinition(f *testing.F) {
	for _, seed := range []struct{ name, description, schema, annotations string }{
		{"send_email", "Sends an email.", `{"type":"object","properties":{"to":{"type":"string"}}}`, `{"readOnlyHint":false}`},
		{"big", "", `{"maximum":18446744073709551615,"minimum":-9223372036854775808}`, ""},
		{"exp", "", `{"maximum":1e400}`, ""},
		{"dup", "", `{"a":1,"a":2}`, ""},
		{"lone", "", `{"\ud800":1}`, ""},
		{"null", "", `null`, `null`},
		{"bad", "", `{"a":`, ""},
	} {
		f.Add(seed.name, seed.description, []byte(seed.schema), []byte(seed.annotations))
	}
	f.Fuzz(func(t *testing.T, name, description string, schema, annotations []byte) {
		def, err := tooling.ReportedDefinition(name, nil, &description, schema, nil, annotations)
		if err != nil {
			return
		}
		sum := sha256.Sum256(def.CanonicalJSON)
		if hex.EncodeToString(sum[:]) != def.SHA256 {
			t.Fatalf("the hash %s is not that of %s", def.SHA256, def.CanonicalJSON)
		}
		parsed, err := canonical.Parse(def.CanonicalJSON)
		if err != nil {
			t.Fatalf("the canonical JSON %s does not parse: %v", def.CanonicalJSON, err)
		}
		again, err := canonical.Encode(parsed)
		if err != nil || !bytes.Equal(again, def.CanonicalJSON) {
			t.Fatalf("the canonical JSON %s is written again as %s, %v", def.CanonicalJSON, again, err)
		}
	})
}
