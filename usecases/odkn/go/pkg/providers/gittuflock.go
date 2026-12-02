package providers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

// PolicyLockPayload is the compiled build-time policy lockfile verified O(1) offline without .git/.
type PolicyLockPayload struct {
	SchemaVersion string `json:"schema_version"`
	RSLEntryID    string `json:"rsl_entry_id"`
	CompiledAt    string `json:"compiled_at"`
	ExpiresAt     string `json:"expires_at"`
	Rules         []struct {
		PathGlob  string   `json:"path_glob"`
		PubKeys   []string `json:"pubkeys"`
		Roles     []string `json:"roles"`
		Threshold int      `json:"threshold"`
	} `json:"rules"`
	RevokedKeys []struct {
		KeyID     string `json:"key_id"`
		RevokedAt string `json:"revoked_at"`
		Reason    string `json:"reason"` // key_compromise | superseded
	} `json:"revoked_keys"`
}

// GittufLockProvider verifies DSSE attestations in O(1) pure Go against .odkn/trust/policy.lock.dsse.json.
type GittufLockProvider struct{}

func (p *GittufLockProvider) ID() string { return "gittuf" }

func (p *GittufLockProvider) Sync(_ context.Context, _ string, _ *httpclient.SafeClient) error {
	return nil
}

func (p *GittufLockProvider) Verify(
	att odkn.AttestationEntry,
	trustFS fs.FS,
	nodeCfg *odkn.NodeTrustConfig,
	now time.Time,
) (odkn.AttributionResult, error) {
	res := odkn.AttributionResult{
		ProviderID: p.ID(),
		EntityType: "individual",
		Status:     "unknown_stale",
	}

	var override odkn.NodeProviderOverride
	if nodeCfg != nil {
		override = nodeCfg.Providers[p.ID()]
	}
	if !override.Enabled || len(override.PublicKeys) == 0 {
		return res, ErrProviderNotTrusted
	}

	rawLock, err := fs.ReadFile(trustFS, "policy.lock.dsse.json")
	if err != nil {
		return res, fmt.Errorf("%w: policy.lock.dsse.json missing", ErrInvalidEnvelope)
	}
	lockEnv, lockPayloadBytes, err := ParseDSSE(rawLock)
	if err != nil {
		return res, err
	}

	// Verify policy.lock.dsse.json was signed by the node-pinned gittuf delegated root key.
	lockVerified := false
	lockPAE := DSSEPAE(lockEnv.PayloadType, lockPayloadBytes)
	for _, s := range lockEnv.Signatures {
		sb, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for _, kSpec := range override.PublicKeys {
			if pub, _, ok := parseEd25519Key(kSpec); ok && ed25519.Verify(pub, lockPAE, sb) {
				lockVerified = true
				break
			}
		}
	}
	if !lockVerified {
		return res, fmt.Errorf("%w: policy.lock.dsse.json signature invalid", ErrInvalidSignature)
	}

	var lock PolicyLockPayload
	if err := json.Unmarshal(lockPayloadBytes, &lock); err != nil {
		return res, fmt.Errorf("%w: parse policy lock payload: %v", ErrInvalidEnvelope, err)
	}
	expTime, err := time.Parse(time.RFC3339, lock.ExpiresAt)
	if err != nil || !now.Before(expTime) {
		res.TrustedByNode = true
		res.Status = "unknown_stale"
		return res, fmt.Errorf("%w: policy.lock.dsse.json expired at %s", ErrStatusExpired, lock.ExpiresAt)
	}

	env, payload, err := ParseDSSE(att.Envelope)
	if err != nil {
		return res, err
	}
	keyID := env.Signatures[0].KeyID
	res.SubjectID = keyID

	for _, rev := range lock.RevokedKeys {
		if rev.KeyID == keyID && rev.Reason == "key_compromise" {
			res.TrustedByNode = true
			res.Status = "revoked"
			return res, fmt.Errorf("%w: key %s compromised in policy.lock", ErrStatusRevoked, keyID)
		}
	}

	sigBytes, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		return res, ErrInvalidSignature
	}
	pae := DSSEPAE(env.PayloadType, payload)
	for _, rule := range lock.Rules {
		for _, kSpec := range rule.PubKeys {
			if pub, _, ok := parseEd25519Key(kSpec); ok && ed25519.Verify(pub, pae, sigBytes) {
				res.TrustedByNode = true
				res.Status = "valid"
				res.Roles = rule.Roles
				res.ValidUntil = expTime.UTC()
				return res, nil
			}
		}
	}
	return res, ErrInvalidSignature
}
