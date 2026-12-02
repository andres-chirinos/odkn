package providers

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
)

func TestInitTrustRegistry_TUFAndTOFUProtection(t *testing.T) {
	dir := t.TempDir()
	// 1. Air-gapped --local-only succeeds offline.
	if err := InitTrustRegistry(context.Background(), dir, InitOptions{LocalOnly: true}); err != nil {
		t.Fatalf("local-only init failed: %v", err)
	}

	// 2. Custom --registry-url without --root-file/--root-sha256 MUST fail (no TOFU).
	if err := InitTrustRegistry(context.Background(), dir, InitOptions{RegistryURL: "https://custom.example/m.json"}); !errors.Is(err, ErrMissingBootstrapRoot) {
		t.Fatalf("expected ErrMissingBootstrapRoot, got %v", err)
	}

	// 3. Valid M-of-N (2-of-3) TUF signed manifest succeeds and writes verified CID file.
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	pub3, _, _ := ed25519.GenerateKey(rand.Reader)

	root := TUFRoot{
		SpecVersion: "1.0.31",
		Version:     1,
		Expires:     "2030-01-01T00:00:00Z",
		Threshold:   2,
	}
	root.Keys = append(root.Keys,
		struct {
			KeyID        string `json:"key_id"`
			Algorithm    string `json:"algorithm"`
			PublicKeyHex string `json:"public_key_hex"`
		}{"k1", "ed25519", hex.EncodeToString(pub1)},
		struct {
			KeyID        string `json:"key_id"`
			Algorithm    string `json:"algorithm"`
			PublicKeyHex string `json:"public_key_hex"`
		}{"k2", "ed25519", hex.EncodeToString(pub2)},
		struct {
			KeyID        string `json:"key_id"`
			Algorithm    string `json:"algorithm"`
			PublicKeyHex string `json:"public_key_hex"`
		}{"k3", "ed25519", hex.EncodeToString(pub3)},
	)
	rootBytes, _ := json.Marshal(root)
	rootFile := filepath.Join(t.TempDir(), "root.json")
	_ = os.WriteFile(rootFile, rootBytes, 0o644)

	cidPayload := []byte(`{"id":"did:example:github","verificationMethod":[],"x-odkn-provider":{"provider_id":"github","provider_type":"github"}}`)
	cidSum := sha256.Sum256(cidPayload)

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/github.cid.json" {
			_, _ = w.Write(cidPayload)
			return
		}
		manifest := RegistryManifest{
			SchemaVersion: "0.3",
			Version:       1,
			ExpiresAt:     "2030-01-01T00:00:00Z",
			Providers: map[string]struct {
				URL    string `json:"url"`
				SHA256 string `json:"sha256"`
			}{
				"github": {URL: srv.URL + "/github.cid.json", SHA256: hex.EncodeToString(cidSum[:])},
			},
		}
		pBytes, _ := json.Marshal(manifest)
		pae := DSSEPAE("application/vnd.odkn.registry+json", pBytes)
		env := DSSEEnvelope{
			PayloadType: "application/vnd.odkn.registry+json",
			Payload:     base64.StdEncoding.EncodeToString(pBytes),
			Signatures: []DSSESignature{
				{KeyID: "k1", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv1, pae))},
				{KeyID: "k2", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, pae))},
			},
		}
		_ = json.NewEncoder(w).Encode(env)
	}))
	defer srv.Close()

	outTrust := filepath.Join(t.TempDir(), ".odkn", "trust")
	err := InitTrustRegistry(context.Background(), outTrust, InitOptions{
		RegistryURL: srv.URL + "/manifest.dsse.json",
		RootFile:    rootFile,
		Client:      httpclient.NewSafeClientForTest(srv.Client()),
		Now:         time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("InitTrustRegistry with valid 2-of-3 TUF root failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outTrust, "providers", "github.cid.json")); err != nil {
		t.Fatalf("expected github.cid.json written: %v", err)
	}
}

func TestBitstringStatusList_ValidRevokedExpiredAndGzipBomb(t *testing.T) {
	makeCred := func(bits []byte, validUntil string) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write(bits)
		_ = gz.Close()
		encoded := "u" + base64.RawURLEncoding.EncodeToString(buf.Bytes())
		cred := map[string]any{
			"id":         "https://example.org/status/1",
			"validUntil": validUntil,
			"credentialSubject": map[string]any{
				"id":            "https://example.org/status/1#list",
				"type":          "BitstringStatusList",
				"statusPurpose": "revocation",
				"encodedList":   encoded,
				"statusSize":    1,
			},
		}
		b, _ := json.Marshal(cred)
		return b
	}

	// Bit 0 = 0 (valid), Bit 1 = 1 (revoked): byte 0 = 0b01000000 = 0x40.
	raw := makeCred([]byte{0x40, 0x00}, "2027-01-01T00:00:00Z")
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	v0, _, err := CheckBitstringStatus(raw, 0, now)
	if err != nil || v0 != 0 {
		t.Fatalf("expected bit 0 valid (0), got val=%d err=%v", v0, err)
	}
	v1, _, err := CheckBitstringStatus(raw, 1, now)
	if err != nil || v1 != 1 {
		t.Fatalf("expected bit 1 revoked (1), got val=%d err=%v", v1, err)
	}

	// Expired validUntil must fail.
	expired := makeCred([]byte{0x00}, "2025-01-01T00:00:00Z")
	if _, _, err := CheckBitstringStatus(expired, 0, now); !errors.Is(err, ErrBitstringExpired) {
		t.Fatalf("expected ErrBitstringExpired, got %v", err)
	}

	// GZIP bomb > 16 MiB must fail cleanly without OOM.
	bomb := makeCred(make([]byte, (16<<20)+1024), "2027-01-01T00:00:00Z")
	if _, _, err := CheckBitstringStatus(bomb, 0, now); !errors.Is(err, ErrBitstringTooLarge) {
		t.Fatalf("expected ErrBitstringTooLarge, got %v", err)
	}
}
