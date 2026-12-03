package validator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateLapazSampleThreeLayerSchemas(t *testing.T) {
	sampleDir := filepath.Join("..", "..", "..", "samples", "lapaz_movilidad")
	schemaDir := filepath.Join("..", "..", "..", "schema")

	findings, err := ValidateBundleDir(sampleDir, Options{
		SchemaPath:         filepath.Join(schemaDir, "odkn-frontmatter.schema.json"),
		AccessSchemaPath:   filepath.Join(schemaDir, "odkn-access-descriptor.schema.json"),
		PolicySchemaPath:   filepath.Join(schemaDir, "odkn-governance-hint.schema.json"),
		ManifestSchemaPath: filepath.Join(schemaDir, "odkn-manifest.schema.json"),
	})
	if err != nil {
		t.Fatalf("ValidateBundleDir failed: %v", err)
	}
	for _, f := range findings {
		if f.Severity == "error" {
			t.Errorf("unexpected error on lapaz_movilidad sample: [%s/%s] %s: %s", f.Code, f.Subcode, f.Path, f.Message)
		}
	}
}

func TestAccessAndGovernanceValidationRules(t *testing.T) {
	dir := t.TempDir()
	schemaDir := filepath.Join("..", "..", "..", "schema")

	// Minimal concept with x-odkn distributions + contracts.
	mustWrite(t, filepath.Join(dir, "datasets", "demo.md"), `---
title: Demo Dataset
type: dataset
x-odkn:
  distributions:
    - ref: https://datos.example.org/demo.parquet
      format: parquet
  contracts:
    - standard: odcs/3.2.0
      path: ./demo.odcs.yaml
      sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
---
Demo body.
`)
	mustWrite(t, filepath.Join(dir, "datasets", "demo.odcs.yaml"), "")

	// Access descriptor with: invalid distribution_ref (E003), missing max_bytes_hint (W011),
	// cli-sandbox with forbidden env_allowlist + missing container_image_digest + placeholder before '--' (E010),
	// and no policy (W012).
	mustWrite(t, filepath.Join(dir, ".odkn", "access", "datasets", "demo.access.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/demo",
  "resources": [
    {
      "id": "bad-tab",
      "access_kind": "tabular-descriptor",
      "distribution_ref": "https://datos.example.org/missing.parquet",
      "connector_id": "duckdb-tabular"
    },
    {
      "id": "bad-cli",
      "access_kind": "cli-sandbox",
      "wrapper_provenance": "third-party-adapter",
      "execution_mode": "oci-ro",
      "binary_id": "legacy-tool",
      "env_allowlist": ["AWS_SECRET_ACCESS_KEY"],
      "argv_template": [{"name": "query"}],
      "network_mode": "none",
      "output_format": "json",
      "connector_id": "cli-json"
    }
  ]
}`)

	// Orphan descriptor without matching .md (E003 / ORPHAN_DESCRIPTOR).
	mustWrite(t, filepath.Join(dir, ".odkn", "access", "datasets", "ghost.access.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/ghost",
  "resources": []
}`)

	findings, err := ValidateBundleDir(dir, Options{
		AccessSchemaPath: filepath.Join(schemaDir, "odkn-access-descriptor.schema.json"),
		PolicySchemaPath: filepath.Join(schemaDir, "odkn-governance-hint.schema.json"),
	})
	if err != nil {
		t.Fatalf("ValidateBundleDir failed: %v", err)
	}

	want := map[string]bool{
		"ODKN-E003/ACCESS_REF_INVALID":         false,
		"ODKN-E003/ORPHAN_DESCRIPTOR":          false,
		"ODKN-E010/CLI_FORBIDDEN_FIELD":        false,
		"ODKN-W011/TABULAR_UNBOUNDED_HINT":     false,
		"ODKN-W012/PROTECTED_ACCESS_NO_POLICY": false,
	}
	for _, f := range findings {
		key := f.Code + "/" + f.Subcode
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("expected finding %s not emitted; got %+v", k, findings)
		}
	}
}

func TestGovernancePolicyAuthoritativeTrueAndHashMismatch(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "datasets", "p.md"), `---
title: Policy Test
type: dataset
---
Body.
`)
	mustWrite(t, filepath.Join(dir, ".odkn", "policy", "datasets", "p.odrl.jsonld"), `{"@type":"Offer"}`)
	mustWrite(t, filepath.Join(dir, ".odkn", "policy", "datasets", "p.policy.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/p",
  "authoritative": true,
  "access_tier_hint": "L0",
  "client_guardrails": {
    "allow_external_llm_context": false,
    "has_personal_data": true
  },
  "odrl_policy_ref": {
    "path": ".odkn/policy/datasets/p.odrl.jsonld",
    "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
  }
}`)

	findings, err := ValidateBundleDir(dir, Options{})
	if err != nil {
		t.Fatalf("ValidateBundleDir failed: %v", err)
	}

	var sawE009, sawE005 bool
	for _, f := range findings {
		if f.Code == "ODKN-E009" && f.Subcode == "POLICY_AUTHORITATIVE_TRUE" {
			sawE009 = true
		}
		if f.Code == "ODKN-E005" && f.Subcode == "POLICY_HASH_MISMATCH" {
			sawE005 = true
		}
	}
	if !sawE009 || !sawE005 {
		t.Fatalf("expected ODKN-E009 and ODKN-E005, got %+v", findings)
	}
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
