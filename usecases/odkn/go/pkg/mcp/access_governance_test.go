package mcp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/attestation"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/packager"
)

func TestMCPAccessAndGovernanceToolsWithGracefulDegradation(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)

	mustWriteFile(t, filepath.Join(dir, "datasets", "rutas.md"), `---
title: Rutas
type: dataset
verified:
  - by: human:ana
    at: "2026-12-01"
x-odkn:
  distributions:
    - ref: https://datos.lapaz.bo/rutas.parquet
      format: parquet
---
Rutas body.
`)
	mustWriteFile(t, filepath.Join(dir, ".odkn", "access", "datasets", "rutas.access.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/rutas",
  "resources": [
    {
      "id": "r0",
      "access_kind": "tabular-descriptor",
      "distribution_ref": "https://datos.lapaz.bo/rutas.parquet",
      "connector_id": "duckdb-tabular",
      "max_bytes_hint": 1000
    }
  ]
}`)
	mustWriteFile(t, filepath.Join(dir, ".odkn", "policy", "datasets", "rutas.policy.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/rutas",
  "authoritative": false,
  "access_tier_hint": "L0",
  "client_guardrails": {
    "allow_external_llm_context": true,
    "has_personal_data": false
  }
}`)

	_, _ = attestation.SignConceptEd25519(dir, "datasets/rutas.md", attestation.SignConceptOptions{
		ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, Now: now,
	})
	_, _ = attestation.SignAccessEd25519(dir, "datasets/rutas", attestation.SignArtifactOptions{
		ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, AttestationRole: odkn.AttestationRoleCurator, Now: now,
	})
	_, _ = attestation.SignPolicyEd25519(dir, "datasets/rutas", attestation.SignArtifactOptions{
		ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, AttestationRole: odkn.AttestationRoleCurator, Now: now,
	})

	cfg := &odkn.NodeTrustConfig{
		Providers: map[string]odkn.NodeProviderOverride{
			"localpubkey": {
				Enabled:    true,
				EntityType: "individual",
				Roles:      []string{odkn.RoleConceptSigner, odkn.RoleOpsSigner, odkn.RoleGovernanceSigner},
				PublicKeys: []string{"ed25519:" + keyHex},
			},
		},
	}

	tarPath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	root, _ := os.OpenRoot(dir)
	manifestBytes, _ := attestation.GenerateManifest(root.FS(), now)
	root.Close()
	if err := packager.PackBundleTarGz(dir, tarPath, packager.PackOptions{ManifestBytes: manifestBytes}); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerOptions{
		BundlePath: tarPath,
		MinTrust:   "production",
		NodeConfig: cfg,
		NowFunc:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	accResp, err := srv.GetAccessDescriptor("datasets/rutas")
	if err != nil {
		t.Fatalf("GetAccessDescriptor failed: %v", err)
	}
	if accResp.Descriptor == nil || len(accResp.Descriptor.Resources) != 1 {
		t.Fatalf("unexpected descriptor: %+v", accResp)
	}
	polResp, err := srv.GetGovernanceHint("datasets/rutas")
	if err != nil {
		t.Fatalf("GetGovernanceHint failed: %v", err)
	}
	if polResp.Hint == nil || polResp.Hint.Authoritative {
		t.Fatalf("unexpected hint: %+v", polResp)
	}

	// Tamper policy.json -> policy degrades -> get_access_descriptor fails closed, get_concept still succeeds!
	mustWriteFile(t, filepath.Join(dir, ".odkn", "policy", "datasets", "rutas.policy.json"), `{"schema_version":"0.3","concept_id":"datasets/rutas","authoritative":false,"access_tier_hint":"L1","client_guardrails":{"allow_external_llm_context":false,"has_personal_data":true}}`)
	srvDeg, err := NewServer(ServerOptions{
		BundlePath: dir,
		MinTrust:   "discovery",
		NodeConfig: cfg,
		NowFunc:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvDeg.Close()

	if _, _, err := srvDeg.GetConcept("datasets/rutas"); err != nil {
		t.Fatalf("expected GetConcept to succeed under graceful degradation: %v", err)
	}
	if deg := srvDeg.GetConceptDegradedLayers("datasets/rutas"); deg["policy"] != "ODKN-E007" {
		t.Fatalf("expected degraded policy ODKN-E007, got %+v", deg)
	}
	if _, err := srvDeg.GetAccessDescriptor("datasets/rutas"); err == nil {
		t.Fatalf("expected GetAccessDescriptor to fail-closed when policy is degraded")
	}
}

func BenchmarkMCPGetAccessDescriptorLevel1(b *testing.B) {
	dir := b.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyHex := hex.EncodeToString(pub)

	_ = os.MkdirAll(filepath.Join(dir, "datasets"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".odkn", "access", "datasets"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "datasets", "rutas.md"), []byte("---\ntitle: Rutas\ntype: dataset\n---\nBody\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".odkn", "access", "datasets", "rutas.access.json"), []byte(`{"schema_version":"0.3","concept_id":"datasets/rutas","resources":[{"id":"r0","access_kind":"tabular-descriptor","distribution_ref":"https://example.org/a.parquet","connector_id":"duckdb-tabular","max_bytes_hint":100}]}`), 0o644)
	_, _ = attestation.SignConceptEd25519(dir, "datasets/rutas.md", attestation.SignConceptOptions{ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, Now: now})
	_, _ = attestation.SignAccessEd25519(dir, "datasets/rutas", attestation.SignArtifactOptions{ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, Now: now})

	tarPath := filepath.Join(b.TempDir(), "bundle.tar.gz")
	_ = packager.PackBundleTarGz(dir, tarPath, packager.PackOptions{})

	srv, err := NewServer(ServerOptions{
		BundlePath: tarPath,
		MinTrust:   "production",
		NodeConfig: &odkn.NodeTrustConfig{
			Providers: map[string]odkn.NodeProviderOverride{
				"localpubkey": {Enabled: true, EntityType: "individual", Roles: []string{odkn.RoleConceptSigner, odkn.RoleOpsSigner}, PublicKeys: []string{"ed25519:" + keyHex}},
			},
		},
		NowFunc: func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	defer srv.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := srv.GetAccessDescriptor("datasets/rutas"); err != nil {
			b.Fatal(err)
		}
	}
}

func mustWriteFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
