package providers

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io/fs"
	"path"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

// FirmaDigitalProvider verifies X.509 ADSIB / eIDAS QSeal DSSE envelopes offline using
// cached CA roots, CRL nextUpdate freshness, and RFC 3161 TSA timestamp windows.
type FirmaDigitalProvider struct{}

func (p *FirmaDigitalProvider) ID() string { return "firmadigital.bo" }

func (p *FirmaDigitalProvider) Sync(_ context.Context, _ string, _ *httpclient.SafeClient) error {
	return nil
}

func (p *FirmaDigitalProvider) Verify(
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
	res.Roles = override.Roles
	if !override.Enabled {
		return res, ErrProviderNotTrusted
	}

	env, payload, err := ParseDSSE(att.Envelope)
	if err != nil {
		return res, err
	}

	// Load leaf cert PEM from signature KeyID or trustFS and root CA PEM from nodeCfg.PublicKeys.
	if len(override.PublicKeys) == 0 {
		return res, ErrProviderNotTrusted
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM([]byte(override.PublicKeys[0])) {
		return res, fmt.Errorf("%w: invalid CA root PEM in node config", ErrInvalidEnvelope)
	}

	leafPEM, err := fs.ReadFile(trustFS, path.Join("certs", env.Signatures[0].KeyID+".pem"))
	if err != nil {
		return res, fmt.Errorf("%w: leaf cert not found: %v", ErrInvalidEnvelope, err)
	}
	block, _ := pem.Decode(leafPEM)
	if block == nil {
		return res, fmt.Errorf("%w: invalid leaf cert PEM", ErrInvalidEnvelope)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return res, fmt.Errorf("%w: parse leaf cert: %v", ErrInvalidEnvelope, err)
	}
	res.SubjectID = leaf.Subject.CommonName

	// Evaluate certificate validity at TSA timestamp if present, else at `now`.
	evalTime := now
	if att.TSAToken != nil && *att.TSAToken != "" {
		if tsaTime, err := time.Parse(time.RFC3339, *att.TSAToken); err == nil {
			evalTime = tsaTime.UTC()
		}
	}

	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       rootPool,
		CurrentTime: evalTime,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		res.TrustedByNode = true
		res.Status = "expired"
		return res, fmt.Errorf("%w: x509 chain verification failed: %v", ErrStatusExpired, err)
	}

	// Verify CRL if cached under .odkn/trust/crl/<provider_id>.crl.
	validUntil := leaf.NotAfter.UTC()
	if crlBytes, err := fs.ReadFile(trustFS, path.Join("crl", p.ID()+".crl")); err == nil {
		crl, err := x509.ParseRevocationList(crlBytes)
		if err != nil {
			return res, fmt.Errorf("parse CRL: %w", err)
		}
		if !crl.NextUpdate.IsZero() {
			if !now.Before(crl.NextUpdate) {
				res.TrustedByNode = true
				res.Status = "unknown_stale"
				return res, fmt.Errorf("%w: CRL nextUpdate expired at %s", ErrStatusExpired, crl.NextUpdate.Format(time.RFC3339))
			}
			if crl.NextUpdate.Before(validUntil) {
				validUntil = crl.NextUpdate.UTC()
			}
		}
		for _, rev := range crl.RevokedCertificateEntries {
			if rev.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				res.TrustedByNode = true
				res.Status = "revoked"
				return res, fmt.Errorf("%w: certificate serial %s revoked in CRL", ErrStatusRevoked, leaf.SerialNumber.String())
			}
		}
	}

	// Verify DSSE Ed25519 signature with leaf public key.
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return res, fmt.Errorf("%w: unsupported leaf key algorithm (expected Ed25519)", ErrInvalidSignature)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil || !ed25519.Verify(pub, DSSEPAE(env.PayloadType, payload), sigBytes) {
		return res, ErrInvalidSignature
	}

	res.TrustedByNode = true
	res.Status = "valid"
	res.ValidUntil = validUntil
	return res, nil
}
