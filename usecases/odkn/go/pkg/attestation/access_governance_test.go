package attestation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

func TestLayerAttestationsCustodianAuthorityAndGracefulDegradation(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)

	writeFile(t, filepath.Join(dir, "datasets", "salud.md"), `---
title: Vacunas Salud
type: dataset
verified:
  - by: human:ana
    at: "2026-12-01"
x-odkn:
  distributions:
    - ref: https://datos.minsalud.gob.bo/vacunas.parquet
      format: parquet
  metadata:
    - standard: dcat/3.0
      ref: https://datos.minsalud.gob.bo/vacunas.jsonld
      publisher:
        name: Ministerio de Salud
        ref: https://minsalud.gob.bo
---
Cuerpo del concepto.
`)
	writeFile(t, filepath.Join(dir, ".odkn", "access", "datasets", "salud.access.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/salud",
  "resources": [
    {
      "id": "vacunas-l0",
      "access_kind": "tabular-descriptor",
      "distribution_ref": "https://datos.minsalud.gob.bo/vacunas.parquet",
      "connector_id": "duckdb-tabular",
      "max_bytes_hint": 1048576
    }
  ]
}`)
	writeFile(t, filepath.Join(dir, ".odkn", "policy", "datasets", "salud.policy.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/salud",
  "authoritative": false,
  "access_tier_hint": "L0",
  "client_guardrails": {
    "allow_external_llm_context": true,
    "has_personal_data": false
  }
}`)

	// Sign concept .md, access descriptor (claiming custodian), and policy hint (curator).
	if _, err := SignConceptEd25519(dir, "datasets/salud.md", SignConceptOptions{
		ProviderID: "localpubkey", KeyID: "key-1", PrivateKey: priv, Now: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAccessEd25519(dir, "datasets/salud", SignArtifactOptions{
		ProviderID: "localpubkey", KeyID: "key-1", PrivateKey: priv,
		AttestationRole: odkn.AttestationRoleCustodian, Now: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SignPolicyEd25519(dir, "datasets/salud", SignArtifactOptions{
		ProviderID: "localpubkey", KeyID: "key-1", PrivateKey: priv,
		AttestationRole: odkn.AttestationRoleCurator, Now: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Case 1: Unauthorized custodian claim (Empresa X not mapped to minsalud.gob.bo) -> ODKN-E007 / AUTHORITY_CLAIM_UNAUTHORIZED
	// while concept .md remains CryptoVerified == true (graceful layer degradation!).
	nodeCfgNoCustodian := &odkn.NodeTrustConfig{
		Providers: map[string]odkn.NodeProviderOverride{
			"localpubkey": {
				Enabled:    true,
				EntityType: "institution",
				Roles:      []string{odkn.RoleConceptSigner, odkn.RoleOpsSigner, odkn.RoleGovernanceSigner},
				PublicKeys: []string{"ed25519:" + keyHex},
			},
		},
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := VerifyBundleFS(root.FS(), VerifyOptions{
		NodeConfig: nodeCfgNoCustodian, MinTrust: "production", Now: now,
	})
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !res1.Reports["datasets/salud"].CryptoVerified {
		t.Fatalf("expected concept .md to remain CryptoVerified under graceful degradation")
	}
	if res1.DegradedLayers["datasets/salud"]["access"] != "ODKN-E007" {
		t.Fatalf("expected degraded access layer ODKN-E007, got %+v", res1.DegradedLayers)
	}

	// Case 2: Authorized custodian mapping -> passes cleanly, and GenerateManifest + SignSnapshotEd25519 anchor all layers.
	nodeCfgCustodian := &odkn.NodeTrustConfig{
		Providers: nodeCfgNoCustodian.Providers,
		Custodians: map[string]string{
			"https://minsalud.gob.bo": "key-1",
		},
	}
	root2, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := GenerateManifest(root2.FS(), now)
	root2.Close()
	if err != nil {
		t.Fatal(err)
	}
	var m odkn.Manifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if len(m.Concepts) != 1 || m.Concepts[0].Access == nil || m.Concepts[0].Policy == nil || len(m.Concepts[0].Attestations) != 3 {
		t.Fatalf("unexpected manifest content: %+v", m)
	}

	snapBytes, err := SignSnapshotEd25519(dir, "localpubkey", "key-1", priv, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".odkn", "manifest.json"), string(manifestBytes))
	writeFile(t, filepath.Join(dir, ".odkn", "attestations", "snapshot.sig.json"), string(snapBytes))

	root3, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := VerifyBundleFS(root3.FS(), VerifyOptions{
		NodeConfig: nodeCfgCustodian, MinTrust: "production", Now: now,
	})
	root3.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.DegradedLayers["datasets/salud"]) != 0 {
		t.Fatalf("expected zero degraded layers with valid custodian mapping, got %+v (access diags: %+v)",
			res2.DegradedLayers, res2.AccessReports["datasets/salud"].Diagnostics)
	}
	if !res2.AccessReports["datasets/salud"].CryptoVerified || !res2.PolicyReports["datasets/salud"].CryptoVerified {
		t.Fatalf("expected access and policy CryptoVerified=true")
	}
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
