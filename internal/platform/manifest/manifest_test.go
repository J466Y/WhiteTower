package manifest_test

import (
	"strings"
	"testing"

	"github.com/J466Y/WhiteTower/internal/platform/manifest"
)

// The reader's own tests, and the vectors that check it on two stacks, are
// in test/conformance/manifest. These test what the core adds: the reading of
// JSON manifests, and refusals that repeat nothing of the manifest.

func TestCanonicalReadsAJSONManifestAsItIs(t *testing.T) {
	for _, tt := range []struct{ name, text, want string }{
		// The YAML reader refuses an exponent, which JSON writes freely.
		{"an exponent", `{"a": 4.2e1, "b": 1.5E-7}`, `{"a":42,"b":1.5e-7}`},
		{"escapes", `{"a": "\/é\t"}`, `{"a":"/é\t"}`},
		{"whitespace first", " \r\n\t{\"b\": [true, null], \"a\": {}}\n", `{"a":{},"b":[true,null]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := manifest.Canonical([]byte(tt.text))
			if err != nil || string(got) != tt.want {
				t.Errorf("got %s, %v; want %s", got, err, tt.want)
			}
		})
	}
}

func TestCanonicalReadsAnyOtherManifestAsYAML(t *testing.T) {
	const yaml = "# A comment first.\nb: [x, 1]\na: 'on'\n"
	got, err := manifest.Canonical([]byte(yaml))
	if err != nil || string(got) != `{"a":"on","b":["x",1]}` {
		t.Errorf("got %s, %v", got, err)
	}
	// A byte order mark is not JSON's whitespace: what follows it is YAML.
	if got, err := manifest.Canonical([]byte("\uFEFF{a: 1}")); err != nil || string(got) != `{"a":1}` {
		t.Errorf("after a byte order mark: got %s, %v", got, err)
	}
}

func TestCanonicalRefusesAJSONManifestThatIsNotIJSON(t *testing.T) {
	for _, tt := range []struct{ name, text string }{
		{"a member twice", `{"a": 1, "a": 1}`},
		{"an integer beyond 2^53 - 1", `{"a": 9007199254740992}`},
		{"a noncharacter", `{"a": "\uFDD0"}`},
		{"text after the object", `{"a": 1} {}`},
		// A flow mapping that starts the document is read as JSON.
		{"a flow mapping of YAML", `{a: 1}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := manifest.Canonical([]byte(tt.text)); err == nil || !strings.Contains(err.Error(), "not I-JSON") {
				t.Errorf("got %s, %v; want it refused as not I-JSON", got, err)
			}
		})
	}
}

// TestARefusalRepeatsNothingOfTheManifest checks that a refusal names what
// is wrong, and never the text, the number, the key or the character that is
// wrong (threat model, T-10).
func TestARefusalRepeatsNothingOfTheManifest(t *testing.T) {
	for _, tt := range []struct{ name, text, secret string }{
		{"a key twice", "s3cr3tkey: 1\ns3cr3tkey: 2", "s3cr3tkey"},
		{"a scalar that is not a string", "a: 0x5ec7e7", "5ec7e7"},
		{"an alias of no anchor", "a: *s3cr3t", "s3cr3t"},
		{"YAML that does not parse", "a: [s3cr3t", "s3cr3t"},
		{"an integer beyond 2^53 - 1 in YAML", "a: 90071992547409931234", "90071992547409931234"},
		{"a number that a double cannot hold in YAML", "a: 0.12345678901234567890123", "12345678901234567890123"},
		{"a noncharacter in YAML", `a: "\uFFFF"`, "FFFF"},
		{"an integer beyond 2^53 - 1 in JSON", `{"a": 90071992547409931234}`, "90071992547409931234"},
		{"a number that a double cannot hold in JSON", `{"a": 0.12345678901234567890123}`, "12345678901234567890123"},
		{"a noncharacter in JSON", `{"a": "\uFDD0"}`, "FDD0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := manifest.Canonical([]byte(tt.text))
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(strings.ToUpper(err.Error()), strings.ToUpper(tt.secret)) {
				t.Errorf("the refusal %q repeats %q", err, tt.secret)
			}
		})
	}
}
