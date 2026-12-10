package modules

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/manifest"
)

// reader returns a registry that only reads manifests: it needs no
// database.
func reader(t testing.TB) *Modules {
	t.Helper()
	cat, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// T-10: a location shows only the member names that the schema defines,
// so that a refusal never repeats a name that a manifest chose.
func TestALocationShowsOnlyTheSchemasNames(t *testing.T) {
	m := reader(t)
	for _, tt := range []struct {
		path []string
		want string
	}{
		{nil, "the manifest"},
		{[]string{"spec", "capabilities", "0", "haltLayers"}, "/spec/capabilities/0/haltLayers"},
		{[]string{"spec", "configSchema", "s3cr3t", "1"}, "/spec/configSchema/*/1"},
	} {
		if got := m.location(tt.path); got != tt.want {
			t.Errorf("location(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

// FuzzReadManifest feeds the registry's reader hostile manifests: it never
// fails but with a refusal, and a manifest it accepts is named by the
// SHA-256 of a canonical JSON that reads back as itself.
func FuzzReadManifest(f *testing.F) {
	m := reader(f)
	seeds, err := filepath.Glob("../../api/manifest/examples/*.yaml")
	if err != nil {
		f.Fatal(err)
	}
	invalid, err := filepath.Glob("../../api/manifest/testdata/invalid/*.yaml")
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range append(seeds, invalid...) {
		raw, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
		if text, err := manifest.Canonical(raw); err == nil {
			f.Add(text)
		}
	}
	f.Add([]byte(`{"apiVersion": "whitetower/v1alpha1", "kind": "ModuleManifest", "metadata": {}, "spec": {}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := m.read(bytes.NewReader(data))
		if err != nil {
			var r *Refusal
			if !errors.As(err, &r) || (r.Kind != Invalid && r.Kind != TooLarge) {
				t.Fatalf("an error that is no refusal of the manifest: %v", err)
			}
			return
		}
		if sum := sha256.Sum256(got.canonical); !bytes.Equal(sum[:], got.sha256) {
			t.Fatal("the hash is not the canonical JSON's")
		}
		again, err := manifest.Canonical(got.canonical)
		if err != nil || !bytes.Equal(again, got.canonical) {
			t.Fatalf("the canonical JSON reads back as %s, %v", again, err)
		}
		if got.doc.Metadata.Name == "" || len(got.doc.Spec.Capabilities) == 0 {
			t.Fatalf("an accepted manifest without its name or capabilities: %+v", got.doc)
		}
	})
}
