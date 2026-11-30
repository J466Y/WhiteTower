package catalog

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The input schema of a definition, with a nested object, sets and a path
// that goes through an array.
const inputSchema = `{"type":"object","properties":{
	"base":{"type":"string"},
	"count":{"type":"integer"},
	"draft":{"type":"boolean"},
	"labels":{"type":"array","items":{"type":"string"}},
	"ids":{"type":"array","items":{"type":"integer"}},
	"ratio":{"type":"number"},
	"options":{"type":"object","properties":{"head":{"type":"string"},"deep":{"type":"object","properties":{"x":{"type":"integer"}}}}},
	"files":{"type":"array","items":{"type":"object","properties":{"path":{"type":"string"}}}},
	"either":{"type":["string","null"]},
	"maybe":{"anyOf":[{"type":"string"},{"type":"null"}]},
	"ref":{"$ref":"#/$defs/name"},
	"Upper":{"Type":"string"},
	"loose":{"type":"object"}
}}`

func TestAnInputSchemaGivesTypesThroughObjectsOnly(t *testing.T) {
	for _, tt := range []struct {
		path []string
		want string // empty when the schema gives no type
	}{
		{[]string{"base"}, "String"},
		{[]string{"count"}, "Long"},
		{[]string{"draft"}, "Bool"},
		{[]string{"labels"}, "Set<String>"},
		{[]string{"ids"}, "Set<Long>"},
		{[]string{"options", "head"}, "String"},
		{[]string{"options", "deep", "x"}, "Long"},
		// A number, an object, a missing property, a path into an array or
		// through a leaf, and a choice of types or a reference, which a
		// tool's own parser may read otherwise, give none.
		{[]string{"ratio"}, ""},
		{[]string{"options"}, ""},
		{[]string{"missing"}, ""},
		{[]string{"files", "path"}, ""},
		{[]string{"base", "length"}, ""},
		{[]string{"either"}, ""},
		{[]string{"maybe"}, ""},
		{[]string{"ref"}, ""},
		{[]string{"loose", "anything"}, ""},
		// Member names are matched exactly, as JSON Schema matches them,
		// never regardless of case as encoding/json matches struct fields.
		{[]string{"Upper"}, ""},
		{[]string{"BASE"}, ""},
	} {
		got, ok := argumentType([]byte(inputSchema), tt.path)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("%v: got %q %v, want %q", tt.path, got, ok, tt.want)
		}
	}
	for _, schema := range []string{"", "null", `"object"`, `{"type":"object","properties":null}`, `{"type":"object","properties":[]}`} {
		if got, ok := argumentType([]byte(schema), []string{"base"}); ok {
			t.Errorf("the schema %q gives %q", schema, got)
		}
	}
}

func TestADefinitionIsReadForItsNameAndInputSchema(t *testing.T) {
	d, ok := parseDefinition([]byte(`{"description":"x","inputSchema":{"type":"object"},"name":"create_issue"}`))
	if !ok || d.name != "create_issue" || string(d.inputSchema) != `{"type":"object"}` {
		t.Fatalf("got %+v %v", d, ok)
	}
	if d, ok := parseDefinition([]byte(`{"name":"no_schema"}`)); !ok || d.inputSchema != nil {
		t.Fatalf("a definition without an input schema: %+v %v", d, ok)
	}
	for _, bad := range []string{`[]`, `{"Name":"x"}`, `{"name":1}`, `not json`} {
		if _, ok := parseDefinition([]byte(bad)); ok {
			t.Errorf("%s read as a definition", bad)
		}
	}
}

// The parser of definitions reads what enforcement points report: untrusted
// bytes. Whatever they hold, and whatever path a reviewer declares, it never
// panics, and the type it reads is one of the five types of Cedar that
// declarations take, or none.
func FuzzTheParserOfDefinitions(f *testing.F) {
	deep := `{"type":"string"}`
	var path []string
	for i := range maxPathLength {
		name := fmt.Sprintf("p%d", maxPathLength-1-i)
		deep = fmt.Sprintf(`{"type":"object","properties":{%q:%s}}`, name, deep)
		path = append([]string{name}, path...)
	}
	for _, seed := range []struct{ definition, path string }{
		{`{"name":"x","inputSchema":` + inputSchema + `}`, "base"},
		{`{"name":"x","inputSchema":` + inputSchema + `}`, "options.deep.x"},
		{`{"name":"x","inputSchema":` + inputSchema + `}`, "files.path"},
		{`{"name":"x","inputSchema":` + inputSchema + `}`, "labels"},
		{`{"name":"x","inputSchema":` + deep + `}`, strings.Join(path, ".")},
		{`{"name":"x","inputSchema":{"$defs":{"a":{"type":"string"}},"properties":{"a":{"$ref":"#/$defs/a"}},"type":"object"}}`, "a"},
		{`{"name":"x","inputSchema":{"properties":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]}},"type":"object"}}`, "a"},
		{`{"name":"x","inputSchema":{"properties":{"a":{"type":["string","null"]}},"type":"object"}}`, "a"},
		{`{"name":"x","inputSchema":{"Properties":{"b":{"type":"string"}},"Type":"object","properties":{"a":{"TYPE":"integer","type":"string"}},"type":"object"}}`, "a"},
		{`{"name":"x","inputSchema":{"Properties":{"b":{"type":"string"}},"Type":"object","properties":{"a":{"TYPE":"integer","type":"string"}},"type":"object"}}`, "b"},
		{`{"name":"x","inputSchema":{"properties":["a"],"type":"object"}}`, "a"},
		{`{"name":"x","inputSchema":{"properties":"a","type":"object"}}`, "a"},
		{`{"name":"x","inputSchema":{"properties":null,"type":"object"}}`, "a"},
		{`{"name":"x","inputSchema":{"properties":{"n":{"maximum":18446744073709551615,"type":"integer"}},"type":"object"}}`, "n"},
		{`{"name":"x","inputSchema":{"properties":{"s":{"items":{"type":"integer"},"type":"array"}},"type":"object"}}`, "s"},
		{`{"name":"x"}`, "a"},
		{`{"name":1}`, "a"},
		{`[]`, ""},
		{`not json`, "a"},
		{``, ""},
	} {
		f.Add([]byte(seed.definition), seed.path)
	}
	types := []string{"String", "Long", "Bool", "Set<String>", "Set<Long>"}
	f.Fuzz(func(t *testing.T, canonical []byte, path string) {
		d, ok := parseDefinition(canonical)
		schema := d.inputSchema
		if !ok {
			// The bytes are read as a schema too, so that the fuzzer reaches
			// the walk without having to build a definition first.
			schema = canonical
		}
		typ, found := argumentType(schema, strings.Split(path, "."))
		if found != slices.Contains(types, typ) {
			t.Fatalf("the path %q of %q gives the type %q, found %v", path, schema, typ, found)
		}
	})
}

func TestMalformedDeclarationsAreRefused(t *testing.T) {
	arg := func(typ, transform string, path ...string) Argument {
		return Argument{Path: path, Transform: transform, Type: typ}
	}
	many := make([]Argument, maxArguments+1)
	for i := range many {
		many[i] = arg("String", "", "p"+strings.Repeat("x", i))
	}
	for _, tt := range []struct {
		name string
		args []Argument
	}{
		{"too many", many},
		{"an empty path", []Argument{arg("String", "")}},
		{"a path too long", []Argument{arg("String", "", strings.Split(strings.Repeat("a,", maxPathLength+1)[1:], ",")...)}},
		{"an empty property name", []Argument{arg("String", "", "")}},
		{"a property name too long", []Argument{arg("String", "", strings.Repeat("é", maxPropertyName+1))}},
		{"a dot", []Argument{arg("String", "", "options.base")}},
		{"a colon", []Argument{arg("String", "", "url:host")}},
		{"a control character", []Argument{arg("String", "", "line\nbreak")}},
		{"a DEL", []Argument{arg("String", "", "del\x7f")}},
		{"a noncharacter", []Argument{arg("String", "", "x\uFFFE")}},
		{"invalid UTF-8", []Argument{arg("String", "", "\xff")}},
		{"an unknown type", []Argument{arg("Number", "", "ratio")}},
		{"an unknown transform", []Argument{arg("String", "uppercase", "base")}},
		{"a transform of an integer", []Argument{arg("Long", "lowercase", "count")}},
		{"a transform of a set of integers", []Argument{arg("Set<Long>", "path", "ids")}},
		{"a name twice", []Argument{arg("String", "", "base"), arg("Long", "", "base")}},
	} {
		err := checkArguments("approval", tt.args)
		if r, ok := errors.AsType[*Refusal](err); !ok || r.Kind != Invalid {
			t.Errorf("%s: got %v, want invalid", tt.name, err)
		}
	}
	// The same path with and without a transform are two arguments.
	ok := []Argument{arg("String", "", "base"), arg("String", "lowercase", "base"), arg("Set<String>", "url_host", "options", "links")}
	if err := checkArguments("approval", ok); err != nil {
		t.Fatal(err)
	}
	if got := ok[2].Name(); got != "options.links:url_host" {
		t.Errorf("name %q", got)
	}
}
