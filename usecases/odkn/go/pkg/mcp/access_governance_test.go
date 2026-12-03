package mcp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func TestMCPHardeningFailClosedAntiOracleAndSignaling(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)

	mustWriteFile(t, filepath.Join(dir, "index.md"), `---
okf_version: "0.3"
title: Restricted Bundle
description: Restricted TLP:AMBER bundle
x-odkn:
  tlp_ceiling: "TLP:AMBER"
---
# Restricted
`)
	mustWriteFile(t, filepath.Join(dir, "datasets", "ok_amber.md"), `---
type: dataset
title: Valid Amber
tags:
  - "TLP:AMBER"
---
Amber content.
`)
	mustWriteFile(t, filepath.Join(dir, "datasets", "tampered_policy.md"), `---
type: dataset
title: Tampered Policy
tags:
  - "TLP:AMBER"
---
Secret content.
`)
	mustWriteFile(t, filepath.Join(dir, ".odkn", "policy", "datasets", "ok_amber.policy.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/ok_amber",
  "authoritative": false,
  "access_tier_hint": "L2",
  "client_guardrails": {
    "has_personal_data": false,
    "allow_external_llm_context": false
  }
}`)
	mustWriteFile(t, filepath.Join(dir, ".odkn", "policy", "datasets", "tampered_policy.policy.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/tampered_policy",
  "authoritative": false,
  "access_tier_hint": "L2",
  "client_guardrails": {
    "has_personal_data": false,
    "allow_external_llm_context": false
  }
}`)

	_, _ = attestation.SignConceptEd25519(dir, "datasets/ok_amber.md", attestation.SignConceptOptions{
		ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, Now: now,
	})
	_, _ = attestation.SignPolicyEd25519(dir, "datasets/ok_amber", attestation.SignArtifactOptions{
		ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, AttestationRole: odkn.AttestationRoleCurator, Now: now,
	})
	_, _ = attestation.SignConceptEd25519(dir, "datasets/tampered_policy.md", attestation.SignConceptOptions{
		ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, Now: now,
	})
	_, _ = attestation.SignPolicyEd25519(dir, "datasets/tampered_policy", attestation.SignArtifactOptions{
		ProviderID: "localpubkey", KeyID: "k1", PrivateKey: priv, AttestationRole: odkn.AttestationRoleCurator, Now: now,
	})

	// Attacker downgrades tampered_policy.policy.json to L0 (or corrupts JSON) to attempt fail-open bypass.
	mustWriteFile(t, filepath.Join(dir, ".odkn", "policy", "datasets", "tampered_policy.policy.json"), `{
  "schema_version": "0.3",
  "concept_id": "datasets/tampered_policy",
  "authoritative": false,
  "access_tier_hint": "L0",
  "client_guardrails": {
    "has_personal_data": false,
    "allow_external_llm_context": true
  }
}`)

	cfg := &odkn.NodeTrustConfig{
		Providers: map[string]odkn.NodeProviderOverride{
			"localpubkey": {
				Enabled:    true,
				EntityType: "individual",
				Roles:      []string{odkn.RoleConceptSigner, odkn.RoleGovernanceSigner},
				PublicKeys: []string{"ed25519:" + keyHex},
			},
		},
	}

	var errBuf bytes.Buffer
	srv, err := NewServer(ServerOptions{
		BundlePath: dir,
		MinTrust:   "production",
		NodeConfig: cfg,
		NowFunc:    func() time.Time { return now },
		ErrWriter:  &errBuf,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// 1. ListConcepts must exclude tampered_policy (fail-closed consistency with GetConcept).
	ids := srv.ListConcepts()
	if len(ids) != 1 || ids[0] != "datasets/ok_amber" {
		t.Fatalf("expected only [datasets/ok_amber] in ListConcepts, got %v", ids)
	}

	// 2. GetConcept must fail-closed on tampered_policy even though attacker downgraded it to L0.
	if _, _, err := srv.GetConcept("datasets/tampered_policy"); err == nil {
		t.Fatalf("expected GetConcept to fail-closed on tampered policy")
	}

	// 3. Stdio protocol signaling + uniform -32000 anti-oracle across all 4 per-concept tools.
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_concept","arguments":{"concept_id":"datasets/ok_amber"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_concept","arguments":{"concept_id":"datasets/tampered_policy"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_trust_report","arguments":{"concept_id":"datasets/does_not_exist"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_access_descriptor","arguments":{"concept_id":"datasets/tampered_policy"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_governance_hint","arguments":{"concept_id":"datasets/tampered_policy"}}}`,
	}, "\n") + "\n"

	var outBuf bytes.Buffer
	if err := srv.ServeStdio(strings.NewReader(reqs), &outBuf); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses, got %d: %s", len(lines), outBuf.String())
	}

	// Check initialize signaling.
	var initResp map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &initResp)
	caps := initResp["result"].(map[string]any)["capabilities"].(map[string]any)
	odknCap := caps["experimental"].(map[string]any)["odkn"].(map[string]any)
	if odknCap["bundle_tlp_ceiling"] != "TLP:AMBER" || odknCap["restricted"] != true {
		t.Fatalf("unexpected initialize odkn capability: %+v", odknCap)
	}

	// Check get_concept signaling on valid restricted concept.
	var okResp map[string]any
	_ = json.Unmarshal([]byte(lines[1]), &okResp)
	res := okResp["result"].(map[string]any)
	if res["tlp"] != "TLP:AMBER" || res["restricted"] != true || res["allow_external_llm_context"] != false {
		t.Fatalf("unexpected get_concept signaling: %+v", res)
	}

	// Check uniform anti-oracle error across all 4 per-concept tools (ids 3..6).
	for i := 2; i < 6; i++ {
		var errResp map[string]any
		_ = json.Unmarshal([]byte(lines[i]), &errResp)
		errObj, ok := errResp["error"].(map[string]any)
		if !ok {
			t.Fatalf("response %d expected error, got %+v", i+1, errResp)
		}
		if errObj["message"] != uniformMCPErrorMessage {
			t.Fatalf("response %d expected uniform message %q, got %q", i+1, uniformMCPErrorMessage, errObj["message"])
		}
	}
	if errBuf.Len() == 0 {
		t.Fatalf("expected detailed diagnostics written to ErrWriter")
	}

	// 4. Corrupt JSON in .policy.json must also fail-closed in discovery mode when bundle is restricted.
	mustWriteFile(t, filepath.Join(dir, ".odkn", "policy", "datasets", "tampered_policy.policy.json"), `{not-valid-json`)
	srvDisc, err := NewServer(ServerOptions{
		BundlePath: dir,
		MinTrust:   "discovery",
		NodeConfig: cfg,
		NowFunc:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer discovery: %v", err)
	}
	defer srvDisc.Close()
	if _, _, err := srvDisc.GetConcept("datasets/tampered_policy"); err == nil {
		t.Fatalf("expected GetConcept to fail-closed on corrupted JSON policy in restricted bundle")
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
