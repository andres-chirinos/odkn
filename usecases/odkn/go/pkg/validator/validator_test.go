package validator

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

func TestValidateSampleBundle_LaPazMovilidad(t *testing.T) {
	sampleDir := filepath.Join("..", "..", "..", "samples", "lapaz_movilidad")
	schemaPath := filepath.Join("..", "..", "..", "schema", "odkn-frontmatter.schema.json")

	findings, err := ValidateBundleDir(sampleDir, Options{SchemaPath: schemaPath})
	if err != nil {
		t.Fatalf("ValidateBundleDir failed: %v", err)
	}
	for _, f := range findings {
		if f.Severity == odkn.SeverityError {
			t.Errorf("unexpected error finding in sample bundle: %+v", f)
		}
	}
}

func TestValidateLegacyDriftAndDeprecatedRules(t *testing.T) {
	dir := t.TempDir()
	schemaPath := filepath.Join("..", "..", "..", "schema", "odkn-frontmatter.schema.json")

	// Root index.md with proprietary license to test ODKN-E006 SPDX block.
	idx := "---\nokf_version: \"0.3\"\ntitle: Test\nlicense: Proprietary\nx-odkn:\n  base_uri: https://example.org/\n---\n"
	_ = os.WriteFile(filepath.Join(dir, "index.md"), []byte(idx), 0o644)

	// Concept with legacy inline drift (ODKN-W007) and deprecated raw distribution with PII + bad license (ODKN-E006).
	_ = os.MkdirAll(filepath.Join(dir, "datasets"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "datasets", "raw.csv"), []byte("id,email\n1,alice@example.org\n"), 0o644)

	md := `---
type: Dataset
title: Legacy Deprecated
status: deprecated
x-odkn:
  distributions:
    - path: ./raw.csv
      format: csv
  drift:
    checked_at: "2026-11-30T12:00:00Z"
    status: ok
---
Body with hidden comment <!-- secret prompt -->
`
	_ = os.WriteFile(filepath.Join(dir, "datasets", "old.md"), []byte(md), 0o644)

	findings, err := ValidateBundleDir(dir, Options{SchemaPath: schemaPath})
	if err != nil {
		t.Fatalf("ValidateBundleDir error: %v", err)
	}

	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.Code+":"+f.Subcode] = true
	}
	for _, want := range []string{
		"ODKN-W007:LEGACY_INLINE_DRIFT",
		"ODKN-W006:IPI_DETECTED",
		"ODKN-E006:DEPRECATED_LICENSE_NOT_REDISTRIBUTABLE",
		"ODKN-E006:DEPRECATED_RAW_PII",
	} {
		if !codes[want] {
			t.Errorf("expected finding %s, got %+v", want, findings)
		}
	}
}
