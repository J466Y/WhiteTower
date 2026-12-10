package modules

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	apimanifest "github.com/J466Y/WhiteTower/api/manifest"
	"github.com/J466Y/WhiteTower/internal/platform/manifest"
)

// maxManifest bounds a manifest: 64 KiB (plan P1-07.1, decision 2), which
// the largest manifest of the contracts' examples fills to a tenth.
const maxManifest = 64 << 10

// maxSchemaErrors bounds the schema's errors that a refusal names.
const maxSchemaErrors = 10

// schemaURL places the manifest schema at a URL, so that its references
// resolve. Nothing is fetched from it.
const schemaURL = "file:///whitetower/manifest/module-manifest.schema.json"

// parsed is a manifest that the registry read and checked, with what it
// keeps of it beside its canonical JSON.
type parsed struct {
	canonical []byte
	sha256    []byte
	doc       document
}

// document is what the registry reads of a manifest that matches the
// schema.
type document struct {
	Metadata struct {
		Name        string  `json:"name"`
		DisplayName *string `json:"displayName"`
		Version     string  `json:"version"`
		Vendor      string  `json:"vendor"`
	} `json:"metadata"`
	Spec struct {
		ContractVersions []string `json:"contractVersions"`
		Identity         string   `json:"identity"`
		Agents           string   `json:"agents"`
		Capabilities     []struct {
			Name string `json:"name"`
		} `json:"capabilities"`
		Events struct {
			Emits []string `json:"emits"`
		} `json:"events"`
	} `json:"spec"`
}

// capabilities are the names of the capabilities that the manifest
// declares.
func (d document) capabilities() []string {
	names := make([]string, len(d.Spec.Capabilities))
	for i, c := range d.Spec.Capabilities {
		names[i] = c.Name
	}
	return names
}

// compileSchema compiles the manifest schema that api/manifest embeds,
// without loading anything else, and returns it with the member names it
// defines. A manifest's configSchema is the module's own, and never
// compiled.
func compileSchema() (*jsonschema.Schema, map[string]bool, error) {
	raw, err := fs.ReadFile(apimanifest.Files, "module-manifest.schema.json")
	if err != nil {
		return nil, nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource(schemaURL, doc); err != nil {
		return nil, nil, err
	}
	schema, err := c.Compile(schemaURL)
	if err != nil {
		return nil, nil, err
	}
	names := map[string]bool{}
	collectNames(doc, names)
	return schema, names, nil
}

// collectNames adds to names the members that every "properties" of a
// schema defines, at any depth.
func collectNames(v any, names map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		for k, sub := range v {
			if props, ok := sub.(map[string]any); ok && k == "properties" {
				for name := range props {
					names[name] = true
				}
			}
			collectNames(sub, names)
		}
	case []any:
		for _, sub := range v {
			collectNames(sub, names)
		}
	}
}

// read reads a manifest of at most maxManifest bytes from body and checks
// it: MAN-1's reading of YAML and JSON and the schema, then MAN-6. An error
// in reading the body is returned as it is, so that the API can tell a body
// too large for the server or too slow.
func (m *Modules) read(body io.Reader) (*parsed, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("reading the manifest: %w", err)
	}
	if len(data) > maxManifest {
		return nil, refuse(TooLarge, "the manifest is larger than 64 KiB")
	}
	text, err := manifest.Canonical(data)
	if err != nil {
		// The reader's refusals name what is wrong and on which line, and
		// never repeat what the manifest holds.
		return nil, refuse(Invalid, "%s", err.Error())
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(text))
	if err != nil {
		return nil, fmt.Errorf("decoding the canonical manifest: %w", err)
	}
	if err := m.schema.Validate(inst); err != nil {
		var ve *jsonschema.ValidationError
		if !errors.As(err, &ve) {
			return nil, fmt.Errorf("checking the manifest against its schema: %w", err)
		}
		return nil, refuse(Invalid, "the manifest does not match the manifest schema: %s", m.describe(ve))
	}
	var doc document
	if err := json.Unmarshal(text, &doc); err != nil {
		return nil, fmt.Errorf("decoding the canonical manifest: %w", err)
	}
	if err := m.checkEmits(doc); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(text)
	return &parsed{canonical: text, sha256: sum[:], doc: doc}, nil
}

// checkEmits refuses a manifest that emits a type that the event catalog
// does not have, that only the core emits, or whose emitters include none
// of the manifest's capabilities (MAN-6). The type is named by its position
// only.
func (m *Modules) checkEmits(doc document) error {
	caps := doc.capabilities()
	for i, name := range doc.Spec.Events.Emits {
		emitters, ok := m.catalog.Emitters(name)
		switch {
		case !ok:
			return refuse(Invalid, "/spec/events/emits/%d: a type that the event catalog does not have (MAN-6)", i)
		case !slices.ContainsFunc(emitters, func(e string) bool { return e != "core" }):
			return refuse(Invalid, "/spec/events/emits/%d: a type that only the core emits (MAN-6)", i)
		case !slices.ContainsFunc(emitters, func(e string) bool { return slices.Contains(caps, e) }):
			return refuse(Invalid, "/spec/events/emits/%d: a type that none of the manifest's capabilities emits (MAN-6)", i)
		}
	}
	return nil
}

// describe names where a manifest breaks its schema, and how, by the
// location and the rule of each error, at most maxSchemaErrors of them:
// never by a value, nor by a member name that the schema does not define.
func (m *Modules) describe(ve *jsonschema.ValidationError) string {
	var found []string
	var walk func(*jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		switch e.ErrorKind.(type) {
		// A value that matches none of several forms is named as one
		// error: the errors of each form would only confuse.
		case *kind.OneOf, *kind.AnyOf:
		default:
			if len(e.Causes) > 0 {
				for _, c := range e.Causes {
					walk(c)
				}
				return
			}
		}
		if s := m.location(e.InstanceLocation) + ": " + rule(e.ErrorKind); !slices.Contains(found, s) {
			found = append(found, s)
		}
	}
	walk(ve)
	slices.Sort(found)
	if len(found) > maxSchemaErrors {
		found = append(found[:maxSchemaErrors], "and more")
	}
	return strings.Join(found, "; ")
}

// index is an array's index in a location.
var index = regexp.MustCompile(`^[0-9]+$`)

// location writes a location of the manifest as a JSON pointer, with any
// member name that the schema does not define left out.
func (m *Modules) location(path []string) string {
	if len(path) == 0 {
		return "the manifest"
	}
	parts := make([]string, len(path))
	for i, p := range path {
		if index.MatchString(p) || m.names[p] {
			parts[i] = p
		} else {
			parts[i] = "*"
		}
	}
	return "/" + strings.Join(parts, "/")
}

// rule says which rule of the schema an error breaks, in words that repeat
// nothing of the manifest: a missing member is named, since the schema
// names it.
func rule(k jsonschema.ErrorKind) string {
	switch k := k.(type) {
	case *kind.Required:
		return "lacks " + strings.Join(k.Missing, ", ")
	case *kind.AdditionalProperties:
		return "a member that the schema does not define"
	case *kind.Type:
		return "a value of a type that the schema does not allow"
	case *kind.Enum, *kind.Const:
		return "a value that the schema does not allow"
	case *kind.Pattern, *kind.Format:
		return "a value of a form that the schema does not allow"
	case *kind.MinLength, *kind.MaxLength, *kind.MinItems, *kind.MaxItems:
		return "a length that the schema does not allow"
	case *kind.UniqueItems:
		return "an item twice"
	case *kind.Contains, *kind.MinContains, *kind.MaxContains:
		return "the items that the schema requires, or too many of one"
	case *kind.OneOf, *kind.AnyOf:
		return "a value that matches none of the forms that the schema allows"
	default:
		return "breaks the rule " + strings.Join(k.KeywordPath(), "/")
	}
}
