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

func TestMCPServer_HotPathLatencyAndRecheckExpiration(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	bundleDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bundleDir, "datasets"), 0o755)
	_ = os.WriteFile(filepath.Join(bundleDir, "index.md"), []byte("---\nokf_version: \"0.3\"\ntitle: MCP Test\n---\n"), 0o644)
	_ = os.WriteFile(filepath.Join(bundleDir, "datasets", "r.md"), []byte("---\ntype: Dataset\ntitle: R\nstale_after: \"2026-12-03T00:00:00Z\"\ngenerated: {by: bot, at: \"2026-12-01T00:00:00Z\"}\nverified:\n  - {by: \"human:ana\", at: \"2026-12-01T01:00:00Z\"}\n---\nBody\n"), 0o644)

	_, err := attestation.SignConceptEd25519(bundleDir, "datasets/r.md", attestation.SignConceptOptions{
		ProviderID: "localpubkey", KeyID: "ana", PrivateKey: priv, Now: now,
	})
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}
	tarPath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := packager.PackBundleTarGz(bundleDir, tarPath, packager.PackOptions{}); err != nil {
		t.Fatalf("pack failed: %v", err)
	}

	currentTime := now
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

	srv, err := NewServer(ServerOptions{
		BundlePath: tarPath,
		MinTrust:   "production",
		NodeConfig: nodeCfg,
		NowFunc:    func() time.Time { return currentTime },
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	// Measure 100 hot calls (must be well below 10ms p95).
	start := time.Now()
	for i := 0; i < 100; i++ {
		rep, _, err := srv.GetConcept("datasets/r")
		if err != nil || rep.IsStale || !rep.CryptoVerified {
			t.Fatalf("call %d failed: rep=%+v err=%v", i, rep, err)
		}
	}
	avg := time.Since(start) / 100
	if avg >= 10*time.Millisecond {
		t.Fatalf("expected <10ms hot-path latency, got avg %v", avg)
	}

	// Advance clock past stale_after -> recheck_at must invalidate cache automatically.
	currentTime = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	rep, _, err := srv.GetConcept("datasets/r")
	if err != nil {
		t.Fatalf("GetConcept after stale_after failed: %v", err)
	}
	if !rep.IsStale {
		t.Fatalf("expected IsStale=true after advancing clock past stale_after")
	}
}

func BenchmarkMCPGetConcept(b *testing.B) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	bundleDir := b.TempDir()
	_ = os.MkdirAll(filepath.Join(bundleDir, "datasets"), 0o755)
	_ = os.WriteFile(filepath.Join(bundleDir, "datasets", "r.md"), []byte("---\ntype: Dataset\ntitle: R\n---\nBody\n"), 0o644)
	_, _ = attestation.SignConceptEd25519(bundleDir, "datasets/r.md", attestation.SignConceptOptions{
		ProviderID: "localpubkey", KeyID: "ana", PrivateKey: priv, Now: now,
	})
	tarPath := filepath.Join(b.TempDir(), "bundle.tar.gz")
	_ = packager.PackBundleTarGz(bundleDir, tarPath, packager.PackOptions{})

	srv, _ := NewServer(ServerOptions{
		BundlePath: tarPath,
		MinTrust:   "production",
		NodeConfig: &odkn.NodeTrustConfig{
			Providers: map[string]odkn.NodeProviderOverride{
				"localpubkey": {Enabled: true, EntityType: "individual", PublicKeys: []string{"ed25519:" + hex.EncodeToString(pub)}},
			},
		},
		NowFunc: func() time.Time { return now },
	})
	defer srv.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := srv.GetConcept("datasets/r"); err != nil {
			b.Fatal(err)
		}
	}
}
