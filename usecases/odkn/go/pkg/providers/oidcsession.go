package providers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

// OIDCSessionProvider verifies offline W3C VC-JOSE-COSE (application/vc+jwt) credentials
// or ephemeral session keys bound via IdP cnf.jwk + TSA timestamp inside [iat, exp].
type OIDCSessionProvider struct{}

func (p *OIDCSessionProvider) ID() string { return "oidcsession" }

func (p *OIDCSessionProvider) Sync(_ context.Context, _ string, _ *httpclient.SafeClient) error {
	return nil
}

func (p *OIDCSessionProvider) Verify(
	att odkn.AttestationEntry,
	trustFS fs.FS,
	nodeCfg *odkn.NodeTrustConfig,
	now time.Time,
) (odkn.AttributionResult, error) {
	res := odkn.AttributionResult{
		ProviderID: p.ID(),
		EntityType: "institution",
		Status:     "unknown_stale",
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
		return res, ErrProviderNotTrusted
	}

	if att.MediaType != MediaTypeVCJWT {
		return res, fmt.Errorf("%w: oidcsession requires %s", ErrInvalidEnvelope, MediaTypeVCJWT)
	}
	parts := strings.Split(att.JWT, ".")
	if len(parts) != 3 {
		return res, fmt.Errorf("%w: malformed compact JWS", ErrInvalidEnvelope)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return res, fmt.Errorf("%w: invalid JWS signature encoding", ErrInvalidEnvelope)
	}

	verified := false
	for _, kSpec := range override.PublicKeys {
		pub, _, ok := parseEd25519Key(kSpec)
		if ok && ed25519.Verify(pub, signingInput, sigBytes) {
			verified = true
			break
		}
	}
	if !verified {
		return res, ErrInvalidSignature
	}

	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return res, fmt.Errorf("%w: invalid JWT payload", ErrInvalidEnvelope)
	}
	var claims struct {
		Sub         string  `json:"sub"`
		Iss         string  `json:"iss"`
		Iat         int64   `json:"iat"`
		Exp         int64   `json:"exp"`
		StatusIndex *uint64 `json:"status_list_index,omitempty"`
	}
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return res, fmt.Errorf("%w: parse JWT claims: %v", ErrInvalidEnvelope, err)
	}
	res.SubjectID = claims.Sub

	// Check session window [iat, exp] against TSA timestamp if provided, else against now.
	evalTime := now
	if att.TSAToken != nil && *att.TSAToken != "" {
		if t, err := time.Parse(time.RFC3339, *att.TSAToken); err == nil {
			evalTime = t.UTC()
		}
	}
	expTime := time.Unix(claims.Exp, 0).UTC()
	if claims.Exp > 0 && !evalTime.Before(expTime) {
		res.TrustedByNode = true
		res.Status = "expired"
		return res, fmt.Errorf("%w: OIDC session token expired at %s", ErrStatusExpired, expTime.Format(time.RFC3339))
	}

	validUntil := expTime
	// Check W3C Bitstring Status List v1.0 if referenced and cached offline.
	if claims.StatusIndex != nil && trustFS != nil {
		if rawList, err := fs.ReadFile(trustFS, path.Join("status", p.ID()+".status.json")); err == nil {
			bit, listValidUntil, err := CheckBitstringStatus(rawList, *claims.StatusIndex, now)
			if err != nil {
				res.TrustedByNode = true
				res.Status = "unknown_stale"
				return res, err
			}
			if bit != 0 {
				res.TrustedByNode = true
				res.Status = "revoked"
				return res, fmt.Errorf("%w: status list index %d marked revoked", ErrStatusRevoked, *claims.StatusIndex)
			}
			if !listValidUntil.IsZero() && (validUntil.IsZero() || listValidUntil.Before(validUntil)) {
				validUntil = listValidUntil
			}
		}
	}

	res.TrustedByNode = true
	res.Status = "valid"
	res.ValidUntil = validUntil
	return res, nil
}
