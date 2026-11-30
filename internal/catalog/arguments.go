package catalog

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// The arguments of a tool that policies may see (RFC-0002, section 7.5;
// contracts, sections 6.11 and 7.7). A reviewer declares them when approving
// the tool, each with its type from the tool's input schema.

// The bounds of a tool's declarations, as the public API gives them.
const (
	maxArguments    = 64
	maxPathLength   = 16
	maxPropertyName = 256 // characters
)

// Argument is an argument of a tool that policies may see: the property
// names that lead to it in the call's arguments, through objects only, its
// transform, and its type.
type Argument struct {
	Path []string
	// Transform is lowercase, path, url_host or email_domain, or empty.
	Transform string
	// Type is the argument's type as Cedar names it: String, Long, Bool,
	// Set<String> or Set<Long>.
	Type string
}

// Name is the argument's key in the tool's record of context.args: its path
// joined with ., followed by : and its transform when it has one.
func (a Argument) Name() string {
	name := strings.Join(a.Path, ".")
	if a.Transform != "" {
		name += ":" + a.Transform
	}
	return name
}

// Policies tells which declared arguments of a tool active policy versions
// read (RFC-0002, section 7.5). A declaration that one reads cannot be
// withdrawn, and the type of one that an active usage rule uses cannot change.
// Plan P1-06 implements it; until then NoPolicies answers that none does.
type Policies interface {
	// ArgumentsInUse returns the declared arguments of a tool, by its key
	// and, for the agent's own tools, its agent, that an active policy
	// version reads, as tx sees them. An approval asks it while it holds
	// the tool's row lock, so it is a plain read that waits for no lock.
	ArgumentsInUse(ctx context.Context, tx *db.Tx, key string, agent *uuid.UUID) ([]ArgumentUse, error)
}

// ArgumentUse is a declared argument that an active policy version reads.
type ArgumentUse struct {
	Name string
	// InUsageRule says whether an active usage rule uses it, which fixes its
	// type.
	InUsageRule bool
}

// NoPolicies answers that no active policy version reads any argument, until
// plan P1-06 brings policies.
type NoPolicies struct{}

// ArgumentsInUse implements Policies.
func (NoPolicies) ArgumentsInUse(context.Context, *db.Tx, string, *uuid.UUID) ([]ArgumentUse, error) {
	return nil, nil
}

// checkArguments refuses declarations that are malformed, over a limit, or
// that declare a name twice, naming the one at fault by its position.
func checkArguments(at string, args []Argument) error {
	if len(args) > maxArguments {
		return refuse(Invalid, "%s.arguments: at most %d", at, maxArguments)
	}
	for i, a := range args {
		field := fmt.Sprintf("%s.arguments[%d]", at, i)
		if len(a.Path) == 0 || len(a.Path) > maxPathLength {
			return refuse(Invalid, "%s.path: from 1 to %d property names", field, maxPathLength)
		}
		for j, name := range a.Path {
			if err := checkPropertyName(fmt.Sprintf("%s.path[%d]", field, j), name); err != nil {
				return err
			}
		}
		if err := oneOf(field+".type", a.Type, "String", "Long", "Bool", "Set<String>", "Set<Long>"); err != nil {
			return err
		}
		if a.Transform != "" {
			if err := oneOf(field+".transform", a.Transform, "lowercase", "path", "url_host", "email_domain"); err != nil {
				return err
			}
			if a.Type != "String" && a.Type != "Set<String>" {
				return refuse(Invalid, "%s.transform: a transform applies to String and Set<String> only", field)
			}
		}
		if slices.ContainsFunc(args[:i], func(b Argument) bool { return b.Name() == a.Name() }) {
			return refuse(Invalid, "%s: another argument of the tool has its name", field)
		}
	}
	return nil
}

// checkPropertyName refuses a property name of a declared path that is empty
// or longer than its limit; that holds . or :, which would make an argument's
// name read two ways; a control character, which the generator of usage rules
// refuses in an argument's name (contracts, section 6.11); or a lone surrogate
// or a noncharacter, which a catalog file, being I-JSON, cannot hold.
func checkPropertyName(field, name string) error {
	switch n := utf8.RuneCountInString(name); {
	case n == 0 || n > maxPropertyName:
		return refuse(Invalid, "%s: from 1 to %d characters", field, maxPropertyName)
	case !utf8.ValidString(name):
		return refuse(Invalid, "%s: not UTF-8, or holds a lone surrogate", field)
	}
	for _, r := range name {
		switch {
		case r == '.' || r == ':':
			return refuse(Invalid, "%s: holds . or :, so it cannot be declared", field)
		case r < 0x20 || r == 0x7F:
			return refuse(Invalid, "%s: holds a control character", field)
		case r >= 0xFDD0 && r <= 0xFDEF || r&0xFFFE == 0xFFFE:
			return refuse(Invalid, "%s: holds a noncharacter", field)
		}
	}
	return nil
}

// definition is what an approval reads of a stored tool definition: its name,
// and its input schema, absent when the definition has none.
type definition struct {
	name        string
	inputSchema json.RawMessage
}

// parseDefinition reads a stored definition, the canonical JSON of the
// members that its hash covers (contracts, section 4.10). Member names are
// matched exactly, never as encoding/json matches struct fields, regardless
// of case, so that the core reads a schema as JSON Schema does.
func parseDefinition(canonical []byte) (definition, bool) {
	var members map[string]json.RawMessage
	var d definition
	if json.Unmarshal(canonical, &members) != nil || json.Unmarshal(members["name"], &d.name) != nil {
		return d, false
	}
	d.inputSchema = members["inputSchema"]
	return d, true
}

// argumentType returns the type, as Cedar names it, that an input schema
// gives the property at the end of path: every property before it must be
// one of an object, through its properties, and the last a string, an
// integer, a boolean, or an array of strings or of integers. It returns false
// for any other path or schema, such as one through an array, a reference or
// a choice of types, which a later change may come to read.
func argumentType(schema json.RawMessage, path []string) (string, bool) {
	node := schema
	for _, name := range path {
		members, ok := schemaObject(node)
		if !ok || schemaType(members) != "object" {
			return "", false
		}
		var properties map[string]json.RawMessage
		if json.Unmarshal(members["properties"], &properties) != nil {
			return "", false
		}
		if node, ok = properties[name]; !ok {
			return "", false
		}
	}
	members, ok := schemaObject(node)
	if !ok {
		return "", false
	}
	switch schemaType(members) {
	case "string":
		return "String", true
	case "integer":
		return "Long", true
	case "boolean":
		return "Bool", true
	case "array":
		items, ok := schemaObject(members["items"])
		if !ok {
			return "", false
		}
		switch schemaType(items) {
		case "string":
			return "Set<String>", true
		case "integer":
			return "Set<Long>", true
		}
	}
	return "", false
}

// schemaObject returns the members of a schema that is a JSON object.
func schemaObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var members map[string]json.RawMessage
	if raw == nil || json.Unmarshal(raw, &members) != nil || members == nil {
		return nil, false
	}
	return members, true
}

// schemaType returns a schema's type when it names a single one, and an
// empty string otherwise.
func schemaType(members map[string]json.RawMessage) string {
	var t string
	if json.Unmarshal(members["type"], &t) != nil {
		return ""
	}
	return t
}
