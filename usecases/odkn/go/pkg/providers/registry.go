package providers

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
)

//go:embed tuf/root.json
var embeddedTUFRootJSON []byte

var (
	ErrMissingBootstrapRoot = errors.New("custom --registry-url requires explicit --root-file or --root-sha256 (TOFU prohibited)")
	ErrBootstrapMismatch    = errors.New("bootstrap root verification failed")
)

// TUFRoot represents the minimal M-of-N TUF root embedded in odkn (zero providers embedded).
type TUFRoot struct {
	SpecVersion string `json:"spec_version"`
	Version     int    `json:"version"`
	Expires     string `json:"expires"`
	Threshold   int    `json:"threshold"`
	Keys        []struct {
		KeyID        string `json:"key_id"`
		Algorithm    string `json:"algorithm"`
		PublicKeyHex string `json:"public_key_hex"`
	} `json:"keys"`
}

// RegistryManifest is the signed remote catalog fetched by `odkn trust init`.
type RegistryManifest struct {
	SchemaVersion string `json:"schema_version"`
	Version       int    `json:"version"`
	ExpiresAt     string `json:"expires_at"`
	Providers     map[string]struct {
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
	} `json:"providers"`
}

// InitOptions configures `odkn trust init`.
type InitOptions struct {
	RegistryURL string
	RootFile    string
	RootSHA256  string
	LocalOnly   bool
	Client      *httpclient.SafeClient
	Now         time.Time
}

// EmbeddedTUFRoot returns a copy of the minimal embedded M-of-N TUF root.
func EmbeddedTUFRoot() ([]byte, *TUFRoot, error) {
	var r TUFRoot
	if err := json.Unmarshal(embeddedTUFRootJSON, &r); err != nil {
		return nil, nil, err
	}
	return embeddedTUFRootJSON, &r, nil
}

// InitTrustRegistry initializes .odkn/trust/ without bundling default providers in the binary.
func InitTrustRegistry(ctx context.Context, trustDir string, opts InitOptions) error {
	if err := os.MkdirAll(filepath.Join(trustDir, "providers"), 0o755); err != nil {
		return err
	}
	if opts.LocalOnly {
		return nil
	}

	var rootBytes []byte
	if opts.RegistryURL != "" {
		// Prohibit silent HTTPS TOFU for custom registries.
		if opts.RootFile == "" && opts.RootSHA256 == "" {
			return ErrMissingBootstrapRoot
		}
		if opts.RootFile != "" {
			b, err := os.ReadFile(opts.RootFile)
			if err != nil {
				return fmt.Errorf("read --root-file: %w", err)
			}
			rootBytes = b
		}
	} else {
		rootBytes = embeddedTUFRootJSON
		opts.RegistryURL = "https://registry.odkn.org/v0.3/manifest.dsse.json"
	}

	if opts.RootSHA256 != "" && len(rootBytes) > 0 {
		sum := sha256.Sum256(rootBytes)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), opts.RootSHA256) {
			return fmt.Errorf("%w: root.json sha256 mismatch", ErrBootstrapMismatch)
		}
	}

	var tufRoot TUFRoot
	if len(rootBytes) > 0 {
		if err := json.Unmarshal(rootBytes, &tufRoot); err != nil {
			return fmt.Errorf("%w: invalid TUF root JSON: %v", ErrBootstrapMismatch, err)
		}
	}

	client := opts.Client
	if client == nil {
		client = httpclient.NewSafeClient()
	}
	resp, err := client.Do(ctx, http.MethodGet, opts.RegistryURL, nil, 4<<20)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry manifest HTTP %d", resp.StatusCode)
	}

	// If only --root-sha256 was given without --root-file, pin the manifest hash directly.
	if len(rootBytes) == 0 && opts.RootSHA256 != "" {
		sum := sha256.Sum256(resp.Body)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), opts.RootSHA256) {
			return fmt.Errorf("%w: manifest sha256 mismatch", ErrBootstrapMismatch)
		}
	}

	env, payload, err := ParseDSSE(resp.Body)
	if err != nil {
		return err
	}
	if len(rootBytes) > 0 {
		if err := VerifyTUFMofN(env, payload, &tufRoot, opts.Now); err != nil {
			return err
		}
	}

	var manifest RegistryManifest
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return fmt.Errorf("parse registry manifest payload: %w", err)
	}

	for pid, entry := range manifest.Providers {
		if err := okf.ValidateProviderID(pid); err != nil {
			return err
		}
		pResp, err := client.Do(ctx, http.MethodGet, entry.URL, nil, 2<<20)
		if err != nil {
			return fmt.Errorf("fetch provider %s: %w", pid, err)
		}
		if pResp.StatusCode != http.StatusOK {
			return fmt.Errorf("fetch provider %s: HTTP %d", pid, pResp.StatusCode)
		}
		sum := sha256.Sum256(pResp.Body)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), entry.SHA256) {
			return fmt.Errorf("%w: provider %s sha256 mismatch", ErrBootstrapMismatch, pid)
		}
		dest := filepath.Join(trustDir, "providers", pid+".cid.json")
		if err := os.WriteFile(dest, pResp.Body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// VerifyTUFMofN verifies that at least root.Threshold distinct root keys signed the DSSE envelope.
func VerifyTUFMofN(env *DSSEEnvelope, payload []byte, root *TUFRoot, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if root.Expires != "" {
		if exp, err := time.Parse(time.RFC3339, root.Expires); err == nil && !now.Before(exp) {
			return fmt.Errorf("%w: TUF root expired at %s", ErrStatusExpired, root.Expires)
		}
	}
	keyMap := make(map[string]ed25519.PublicKey, len(root.Keys))
	for _, k := range root.Keys {
		raw, err := hex.DecodeString(k.PublicKeyHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keyMap[k.KeyID] = ed25519.PublicKey(raw)
	}

	pae := DSSEPAE(env.PayloadType, payload)
	verifiedKeys := map[string]struct{}{}
	for _, sig := range env.Signatures {
		pub, ok := keyMap[sig.KeyID]
		if !ok {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(sig.Sig)
		if err != nil {
			continue
		}
		if ed25519.Verify(pub, pae, sigBytes) {
			verifiedKeys[sig.KeyID] = struct{}{}
		}
	}
	if len(verifiedKeys) < root.Threshold {
		return fmt.Errorf("%w: verified %d/%d TUF root signatures", ErrBootstrapMismatch, len(verifiedKeys), root.Threshold)
	}
	return nil
}

// LoadNodeTrustConfig loads ~/.config/odkn/trust_providers.yaml (or an explicit path).
func LoadNodeTrustConfig(path string) (*odkn.NodeTrustConfig, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return &odkn.NodeTrustConfig{Providers: map[string]odkn.NodeProviderOverride{}}, nil
		}
		path = filepath.Join(home, ".config", "odkn", "trust_providers.yaml")
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &odkn.NodeTrustConfig{Providers: map[string]odkn.NodeProviderOverride{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg odkn.NodeTrustConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse node trust config %s: %w", path, err)
	}
	if cfg.Providers == nil {
		cfg.Providers = map[string]odkn.NodeProviderOverride{}
	}
	return &cfg, nil
}

// Registry dispatches offline verification across registered VerificationProviders.
type Registry struct {
	providers map[string]VerificationProvider
}

// NewCoreRegistry constructs a Registry with the two Hito B Core providers (localpubkey, github).
func NewCoreRegistry() *Registry {
	r := &Registry{providers: map[string]VerificationProvider{}}
	r.Register(&LocalPubKeyProvider{})
	r.Register(&GitHubSigstoreProvider{})
	return r
}

// NewFullRegistry constructs a Registry with both Core (Hito B) and Institutional Extension (Hito C) providers.
func NewFullRegistry() *Registry {
	r := NewCoreRegistry()
	r.Register(&FirmaDigitalProvider{})
	r.Register(&OIDCSessionProvider{})
	r.Register(&DIDWebVHProvider{})
	r.Register(&GittufLockProvider{})
	return r
}

// Register adds a VerificationProvider to the registry.
func (r *Registry) Register(p VerificationProvider) {
	r.providers[p.ID()] = p
}

// Get returns a provider by ID.
func (r *Registry) Get(id string) (VerificationProvider, bool) {
	p, ok := r.providers[id]
	return p, ok
}
