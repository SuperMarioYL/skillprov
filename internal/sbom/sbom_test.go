package sbom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Build must produce a CycloneDX-shaped document with one component per file.
func TestBuildCycloneDXSubset(t *testing.T) {
	files := map[string]string{
		"SKILL.md":         "aa",
		"scripts/run.sh":   "bb",
		"scripts/other.sh": "cc",
	}
	bom := Build("demo-skill", "1.2.3", "9.9.9", files)

	if bom.BOMFormat != "CycloneDX" {
		t.Errorf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	if bom.SpecVersion != "1.5" {
		t.Errorf("specVersion = %q, want 1.5", bom.SpecVersion)
	}
	if len(bom.Components) != len(files) {
		t.Errorf("components = %d, want %d", len(bom.Components), len(files))
	}
	if bom.Metadata.Component.Name != "demo-skill" || bom.Metadata.Component.Version != "1.2.3" {
		t.Errorf("root component = %+v", bom.Metadata.Component)
	}

	// Components must be sorted by name for determinism.
	for i := 1; i < len(bom.Components); i++ {
		if bom.Components[i-1].Name > bom.Components[i].Name {
			t.Errorf("components not sorted: %q before %q",
				bom.Components[i-1].Name, bom.Components[i].Name)
		}
	}
}

// The SBOM tool metadata must record the generator version it was given, not a
// frozen placeholder — through v0.6 every emitted SBOM claimed "0.1.0" because
// the version was hardcoded in Build (v0.7, fix-sbom-tool-version-drift).
func TestBuildRecordsToolVersion(t *testing.T) {
	for _, v := range []string{"dev", "0.7.0", "v1.2.3-rc1"} {
		bom := Build("s", "1.0.0", v, map[string]string{"a": "aa"})
		if len(bom.Metadata.Tools) != 1 {
			t.Fatalf("tools = %d, want 1", len(bom.Metadata.Tools))
		}
		if got := bom.Metadata.Tools[0].Version; got != v {
			t.Errorf("tool version = %q, want %q", got, v)
		}
	}
}

// The serialized SBOM must be valid JSON and round-trip.
func TestSBOMWriteValidJSON(t *testing.T) {
	dir := t.TempDir()
	bom := Build("s", "0.1.0", "dev", map[string]string{"a": "0badc0de"})
	if err := bom.Write(dir, "sbom.cdx.json"); err != nil {
		t.Fatalf("write: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "sbom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("written SBOM is not valid JSON: %v", err)
	}
	if doc["bomFormat"] != "CycloneDX" {
		t.Errorf("round-tripped bomFormat = %v", doc["bomFormat"])
	}
}

// v0.10 fix-atomic-artifact-writes: BOM.Write replaces the file atomically,
// leaves no temp file behind, and preserves the prior SBOM when the directory
// cannot be written.
func TestSBOMWriteAtomic(t *testing.T) {
	dir := t.TempDir()
	bom := Build("s", "0.1.0", "dev", map[string]string{"a": "0badc0de"})
	if err := bom.Write(dir, "sbom.cdx.json"); err != nil {
		t.Fatalf("write: %v", err)
	}
	target := filepath.Join(dir, "sbom.cdx.json")
	original, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "sbom.cdx.json" {
		t.Errorf("write left extra temp files behind: %v", entries)
	}

	if os.Geteuid() == 0 {
		t.Skip("root can write to read-only directories")
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	if err := Build("s", "0.1.0", "dev", map[string]string{"a": "new"}).Write(dir, "sbom.cdx.json"); err == nil {
		t.Fatalf("write into read-only directory unexpectedly succeeded")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("existing SBOM changed on failed write")
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "sbom.cdx.json" {
		t.Errorf("failed write left extra files behind: %v", entries)
	}
}
