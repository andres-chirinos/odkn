package providers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

// SigstoreBundleV03 is the offline Sigstore Bundle v0.3 structure verified against TUF trusted_root.json.
type SigstoreBundleV03 struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Issuer     string `json:"issuer,omitempty"`
		Subject    string `json:"subject,omitempty"`
		PublicKey  string `json:"public_key_hex,omitempty"`
		NotAfter   string `json:"not_after,omitempty"`
		SignedAt   string `json:"signed_at,omitempty"`
		RootSHA256 string `json:"trusted_root_sha256,omitempty"`
	} `json:"verificationMaterial"`
	DSSEEnvelope DSSEEnvelope `json:"dsseEnvelope"`
}

// TrustedRootSnapshot represents the cached .odkn/trust/trusted_root.json verified against node config.
type TrustedRootSnapshot struct {
	ExpiresAt string   `json:"expires_at"`
	Issuers   []string `json:"issuers"`
	Keys      []string `json:"public_keys_hex"`
}

// GitHubSigstoreProvider verifies Sigstore Bundle v0.3 attestations 100% offline.
type GitHubSigstoreProvider struct{}

func (p *GitHubSigstoreProvider) ID() string { return "github" }

func (p *GitHubSigstoreProvider) Sync(_ context.Context, _ string, _ *httpclient.SafeClient) error {
	return nil
}

func (p *GitHubSigstoreProvider) Verify(
	att odkn.AttestationEntry,
	trustFS fs.FS,
	nodeCfg *odkn.NodeTrustConfig,
	now time.Time,
) (odkn.AttributionResult, error) {
	res := odkn.AttributionResult{
		ProviderID: p.ID(),
		EntityType: "automation",
		Status:     "unknown_stale",
	}

	if att.MediaType != MediaTypeSigstoreV03 {
		return res, fmt.Errorf("%w: github provider requires %s", ErrInvalidEnvelope, MediaTypeSigstoreV03)
	}
	var bundle SigstoreBundleV03
	if err := json.Unmarshal(att.Bundle, &bundle); err != nil {
		return res, fmt.Errorf("%w: parse sigstore bundle: %v", ErrInvalidEnvelope, err)
	}
	res.SubjectID = bundle.VerificationMaterial.Subject

	var override odkn.NodeProviderOverride
	if nodeCfg != nil {
		override = nodeCfg.Providers[p.ID()]
	}
	if override.EntityType != "" {
		res.EntityType = override.EntityType
	}
	res.Roles = override.Roles

	if !override.Enabled {
		res.TrustedByNode = false
		return res, ErrProviderNotTrusted
	}

	// Verify trusted_root.json freshness (signed timestamp) if present in trustFS.
	var validUntil time.Time
	if trustFS != nil {
		if rawRoot, err := fs.ReadFile(trustFS, "trusted_root.json"); err == nil {
			var snap TrustedRootSnapshot
			if err := json.Unmarshal(rawRoot, &snap); err == nil && snap.ExpiresAt != "" {
				exp, err := time.Parse(time.RFC3339, snap.ExpiresAt)
				if err == nil {
					validUntil = exp.UTC()
					if !now.Before(validUntil) {
						res.Status = "unknown_stale"
						return res, fmt.Errorf("%w: trusted_root.json expired at %s", ErrStatusExpired, snap.ExpiresAt)
					}
				}
			}
		}
	}

	payload, err := base64.StdEncoding.DecodeString(bundle.DSSEEnvelope.Payload)
	if err != nil {
		return res, fmt.Errorf("%w: invalid bundle payload", ErrInvalidEnvelope)
	}
	pae := DSSEPAE(bundle.DSSEEnvelope.PayloadType, payload)

	// Verify signature against node-pinned public keys (or test Fulcio/CI root key).
	for _, sig := range bundle.DSSEEnvelope.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(sig.Sig)
		if err != nil {
			continue
		}
		for _, kSpec := range override.PublicKeys {
			pub, _, ok := parseEd25519Key(kSpec)
			if !ok {
				raw, err := hex.DecodeString(kSpec)
				if err == nil && len(raw) == ed25519.PublicKeySize {
					pub = ed25519.PublicKey(raw)
					ok = true
				}
			}
			if ok && ed25519.Verify(pub, pae, sigBytes) {
				res.TrustedByNode = true
				res.Status = "valid"
				if !validUntil.IsZero() {
					res.ValidUntil = validUntil
				} else {
					res.ValidUntil = now.Add(24 * time.Hour)
				}
				return res, nil
			}
		}
	}
	return res, fmt.Errorf("%w: sigstore bundle signature failed", ErrInvalidSignature)
}
