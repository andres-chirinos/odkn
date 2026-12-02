package attestation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/packager"
)

func TestSignVerifyRollbackStrippingAndAssetTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	bundleDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bundleDir, "datasets"), 0o755)
	_ = os.WriteFile(filepath.Join(bundleDir, "index.md"), []byte("---\nokf_version: \"0.3\"\ntitle: Signed Bundle\nx-odkn:\n  trust_policy: signed-required\n---\n"), 0o644)
	_ = os.WriteFile(filepath.Join(bundleDir, "datasets", "a.odcs.yaml"), []byte("version: 3.2.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(bundleDir, "datasets", "a.md"), []byte("---\ntype: Dataset\ntitle: A\ngenerated: {by: bot, at: \"2026-12-01T00:00:00Z\"}\nverified:\n  - {by: \"human:ana\", at: \"2026-12-01T01:00:00Z\"}\nx-odkn:\n  contracts:\n    - standard: odcs/3.2.0\n      path: ./a.odcs.yaml\n---\nBody\n"), 0o644)

	// Sign concept, index, and snapshot.
	if _, err := SignConceptEd25519(bundleDir, "datasets/a.md", SignConceptOptions{
		ProviderID: "localpubkey", KeyID: "ana", PrivateKey: priv, Generation: 1, Now: now,
	}); err != nil {
		t.Fatalf("SignConceptEd25519 failed: %v", err)
	}
	if _, err := SignIndexEd25519(bundleDir, "localpubkey", "ana", priv, now); err != nil {
		t.Fatalf("SignIndexEd25519 failed: %v", err)
	}
	snapBytes, err := SignSnapshotEd25519(bundleDir, "localpubkey", "ana", priv, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("SignSnapshotEd25519 failed: %v", err)
	}

	tarPath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := packager.PackBundleTarGz(bundleDir, tarPath, packager.PackOptions{SnapshotBytes: snapBytes}); err != nil {
		t.Fatalf("PackBundleTarGz failed: %v", err)
	}

	nodeCfg := &odkn.NodeTrustConfig{
		Providers: map[string]odkn.NodeProviderOverride{
			"localpubkey": {
				Enabled:    true,
				EntityType: "individual",
				Roles:      []string{"concept_signer", "bundle_maintainer"},
				PublicKeys: []string{"ed25519:" + hex.EncodeToString(pub)},
			},
		},
	}

	// 1. Verify valid portable tarball offline.
	bfs, _, cleanup, err := packager.OpenBundleFS(tarPath)
	if err != nil {
		t.Fatalf("OpenBundleFS failed: %v", err)
	}
	defer cleanup()

	vres, err := VerifyBundleFS(bfs, VerifyOptions{NodeConfig: nodeCfg, RequireSigned: true, MinTrust: "production", Now: now})
	if err != nil {
		t.Fatalf("VerifyBundleFS failed: %v", err)
	}
	if len(vres.BundleFindings) != 0 {
		t.Fatalf("unexpected bundle findings: %+v", vres.BundleFindings)
	}
	rep := vres.Reports["datasets/a"]
	if rep == nil || rep.TrustTier != "human-reviewed" || rep.CryptoTier != "human-signed" || !rep.CryptoVerified {
		t.Fatalf("unexpected verification report: %+v", rep)
	}

	// 2. Tamper local asset a.odcs.yaml -> must trigger ODKN-E007 (SIG_ASSET_MISMATCH).
	_ = os.WriteFile(filepath.Join(bundleDir, "datasets", "a.odcs.yaml"), []byte("version: 9.9.9-tampered\n"), 0o644)
	bfsDir, _, cleanupDir, _ := packager.OpenBundleFS(bundleDir)
	defer cleanupDir()
	tamperRes, _ := VerifyBundleFS(bfsDir, VerifyOptions{NodeConfig: nodeCfg, Now: now})
	foundMismatch := false
	for _, d := range tamperRes.Reports["datasets/a"].Diagnostics {
		if d.Code == "ODKN-E007" && d.Subcode == "SIG_ASSET_MISMATCH" {
			foundMismatch = true
		}
	}
	if !foundMismatch || tamperRes.Reports["datasets/a"].CryptoVerified {
		t.Fatalf("expected SIG_ASSET_MISMATCH and CryptoVerified=false, got %+v", tamperRes.Reports["datasets/a"])
	}

	// 3. Delete concept .sig.json under signed-required -> must trigger ODKN-E008.
	_ = os.Remove(filepath.Join(bundleDir, ".odkn", "attestations", "concepts", "datasets", "a.sig.json"))
	stripRes, _ := VerifyBundleFS(bfsDir, VerifyOptions{NodeConfig: nodeCfg, Now: now})
	foundE008 := false
	for _, d := range stripRes.Reports["datasets/a"].Diagnostics {
		if d.Code == "ODKN-E008" && d.Subcode == "ATTESTATION_MISSING_STRICT" {
			foundE008 = true
		}
	}
	if !foundE008 {
		t.Fatalf("expected ODKN-E008 ATTESTATION_MISSING_STRICT, got %+v", stripRes.Reports["datasets/a"].Diagnostics)
	}
}
