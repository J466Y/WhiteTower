package catalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// A ReportDefinitions call over a limit, or with a definition that is not
// JSON or has no canonical JSON, is refused as a whole, naming the
// definition at fault by its position.
func TestAMalformedCallOfDefinitionsIsRefusedAsAWhole(t *testing.T) {
	valid := ReportedDefinition{Name: "send_email", InputSchema: []byte(`{"type":"object"}`)}
	big := strings.Repeat("a", maxSchema)
	for _, tt := range []struct {
		name   string
		edit   func(*ReportedDefinition)
		detail string
	}{
		{"no name", func(d *ReportedDefinition) { d.Name = "" }, "definitions[1].name: required"},
		{"a control character in the name", func(d *ReportedDefinition) { d.Name = "send\nemail" }, "definitions[1].name"},
		{"a title over 256 bytes", func(d *ReportedDefinition) { d.Title = new(strings.Repeat("t", maxName+1)) }, "definitions[1].title: longer"},
		{"a description over 16 KiB", func(d *ReportedDefinition) { d.Description = new(strings.Repeat("d", maxDescription+1)) }, "definitions[1].description: longer"},
		{"a description that is not UTF-8", func(d *ReportedDefinition) { d.Description = new("\xff") }, "definitions[1].description: not UTF-8"},
		{"a schema over 64 KiB", func(d *ReportedDefinition) { d.InputSchema = []byte(`"` + big + `"`) }, "definitions[1].inputSchema: longer"},
		{"annotations over 4 KiB", func(d *ReportedDefinition) { d.Annotations = []byte(`"` + strings.Repeat("a", maxAnnotations) + `"`) }, "definitions[1].annotations: longer"},
		{"a schema that is not JSON", func(d *ReportedDefinition) { d.OutputSchema = []byte(`{"type":`) }, "definitions[1]: a schema"},
		{"a member name that repeats", func(d *ReportedDefinition) { d.InputSchema = []byte(`{"a":1,"a":2}`) }, "definitions[1]: no canonical JSON"},
		{"the escape of a lone surrogate", func(d *ReportedDefinition) { d.InputSchema = []byte(`{"a":"\ud800"}`) }, "definitions[1]: no canonical JSON"},
		{"a number beyond a double", func(d *ReportedDefinition) { d.Annotations = []byte(`{"n":1e400}`) }, "definitions[1]: no canonical JSON"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := valid
			tt.edit(&d)
			_, err := prepareDefinitions([]ReportedDefinition{valid, d})
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Kind != Invalid || !strings.Contains(refusal.Detail, tt.detail) {
				t.Fatalf("got %v, want a refusal that names %q", err, tt.detail)
			}
		})
	}
	// A call is at most 4 MiB, the contracts' message limit.
	var many []ReportedDefinition
	for len(many)*maxSchema <= maxDefinitionsBytes {
		many = append(many, ReportedDefinition{Name: "x", InputSchema: []byte(`"` + big[:maxSchema-2] + `"`)})
	}
	if _, err := prepareDefinitions(many); err == nil || !strings.Contains(err.Error(), "at most 4194304 bytes") {
		t.Errorf("a call over 4 MiB: %v", err)
	}
	// A JSON text null leaves its member out, as an absent one is, and a
	// definition sent twice is prepared once.
	nulls := ReportedDefinition{Name: "send_email", InputSchema: []byte(`{"type":"object"}`), OutputSchema: []byte("null")}
	prepared, err := prepareDefinitions([]ReportedDefinition{valid, nulls})
	if err != nil || len(prepared) != 1 || string(prepared[0].canonical) != `{"inputSchema":{"type":"object"},"name":"send_email"}` {
		t.Errorf("prepared %+v %v", prepared, err)
	}
}

// What a ReportDefinitions call carries is untrusted: whatever it holds, the
// call is prepared or refused, never fails otherwise, and what is prepared is
// stored under the SHA-256 of its bytes, as the database checks.
func FuzzThePreparationOfDefinitions(f *testing.F) {
	f.Add("send_email", "Sends an email.", []byte(`{"type":"object","properties":{"to":{"type":"string"}}}`), []byte(`null`))
	f.Add("big", "", []byte(`{"maximum":18446744073709551615}`), []byte(``))
	f.Add("dup", "", []byte(`{"a":1,"a":2}`), []byte(`{"title":"\ud800"}`))
	f.Add("x\x00", "\xff", []byte(`{`), []byte(`1e400`))
	f.Fuzz(func(t *testing.T, name, description string, schema, annotations []byte) {
		prepared, err := prepareDefinitions([]ReportedDefinition{{Name: name, Description: &description, InputSchema: schema, Annotations: annotations}})
		if err != nil {
			if _, ok := errors.AsType[*Refusal](err); !ok {
				t.Fatalf("a call failed otherwise than refused: %v", err)
			}
			return
		}
		for _, d := range prepared {
			sum := sha256.Sum256(d.canonical)
			if !bytes.Equal(sum[:], d.hash) || hex.EncodeToString(d.hash) != d.sha256 || len(d.canonical) > maxCanonical {
				t.Fatalf("a definition prepared under the wrong hash: %+v", d)
			}
		}
	})
}
