package providers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

// LocalPubKeyProvider verifies Ed25519 DSSE envelopes offline against keys pinned in
// ~/.config/odkn/trust_providers.yaml (never trusting unpinned bundle keys).
type LocalPubKeyProvider struct{}

func (p *LocalPubKeyProvider) ID() string { return "localpubkey" }

func (p *LocalPubKeyProvider) Sync(_ context.Context, _ string, _ *httpclient.SafeClient) error {
	return nil
}

func (p *LocalPubKeyProvider) Verify(
	att odkn.AttestationEntry,
	_ fs.FS,
	nodeCfg *odkn.NodeTrustConfig,
	_ time.Time,
) (odkn.AttributionResult, error) {
	res := odkn.AttributionResult{
		ProviderID: p.ID(),
		EntityType: "individual",
		Status:     "unknown_stale",
	}

	if att.MediaType != MediaTypeDSSE {
		return res, fmt.Errorf("%w: localpubkey requires %s, got %s", ErrInvalidEnvelope, MediaTypeDSSE, att.MediaType)
	}
	env, payload, err := ParseDSSE(att.Envelope)
	if err != nil {
		return res, err
	}

	var override odkn.NodeProviderOverride
	if nodeCfg != nil {
		override = nodeCfg.Providers[p.ID()]
	}
	if override.EntityType != "" {
		res.EntityType = override.EntityType
	}
	res.Roles = override.Roles

	if !override.Enabled || len(override.PublicKeys) == 0 {
		res.TrustedByNode = false
		res.Status = "valid"
		if len(env.Signatures) > 0 {
			res.SubjectID = env.Signatures[0].KeyID
		}
		return res, ErrProviderNotTrusted
	}

	revoked := make(map[string]struct{}, len(override.Revoked))
	for _, r := range override.Revoked {
		revoked[strings.ToLower(r)] = struct{}{}
	}

	pae := DSSEPAE(env.PayloadType, payload)
	for _, sig := range env.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(sig.Sig)
		if err != nil {
			continue
		}
		for _, rawKey := range override.PublicKeys {
			pub, keyID, ok := parseEd25519Key(rawKey)
			if !ok {
				continue
			}
			if ed25519.Verify(pub, pae, sigBytes) {
				sub := sig.KeyID
				if sub == "" {
					sub = keyID
				}
				res.SubjectID = sub
				res.TrustedByNode = true
				if _, isRev := revoked[strings.ToLower(sub)]; isRev {
					res.Status = "revoked"
					return res, fmt.Errorf("%w: key %s revoked in node config", ErrStatusRevoked, sub)
				}
				if _, isRev := revoked[strings.ToLower(rawKey)]; isRev {
					res.Status = "revoked"
					return res, fmt.Errorf("%w: key %s revoked in node config", ErrStatusRevoked, sub)
				}
				res.Status = "valid"
				// Local pinned keys do not expire unless revoked; set far future sentinel.
				res.ValidUntil = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
				return res, nil
			}
		}
	}

	return res, fmt.Errorf("%w: no pinned localpubkey verified signature", ErrInvalidSignature)
}

// parseEd25519Key parses "ed25519:<hex>" or raw 64-char hex Ed25519 public key.
func parseEd25519Key(spec string) (ed25519.PublicKey, string, bool) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(spec), "ed25519:")
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, "", false
	}
	return ed25519.PublicKey(raw), "ed25519:" + trimmed[:16], true
}
