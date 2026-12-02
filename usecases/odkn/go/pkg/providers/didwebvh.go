package providers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

// DIDWebVHProvider verifies DSSE attestations offline against cached <prefix>.did.jsonl logs.
type DIDWebVHProvider struct{}

func (p *DIDWebVHProvider) ID() string { return "did-webvh" }

func (p *DIDWebVHProvider) Sync(_ context.Context, _ string, _ *httpclient.SafeClient) error {
	return nil
}

type didLogEntry struct {
	VersionID  string `json:"versionId"`
	State      struct {
		ID                 string `json:"id"`
		Deactivated        bool   `json:"deactivated,omitempty"`
		VerificationMethod []struct {
			ID           string `json:"id"`
			PublicKeyHex string `json:"publicKeyHex"`
		} `json:"verificationMethod"`
	} `json:"state"`
}

func (p *DIDWebVHProvider) Verify(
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
	prefix := env.Signatures[0].KeyID
	rawLog, err := fs.ReadFile(trustFS, path.Join("dids", prefix+".did.jsonl"))
	if err != nil {
		return res, fmt.Errorf("%w: did log not cached: %v", ErrInvalidEnvelope, err)
	}

	var latest *didLogEntry
	scanner := bufio.NewScanner(bytes.NewReader(rawLog))
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var e didLogEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return res, fmt.Errorf("%w: malformed did.jsonl entry", ErrInvalidEnvelope)
		}
		latest = &e
	}
	if latest == nil {
		return res, fmt.Errorf("%w: empty did.jsonl", ErrInvalidEnvelope)
	}
	res.SubjectID = latest.State.ID
	if latest.State.Deactivated {
		res.TrustedByNode = true
		res.Status = "revoked"
		return res, fmt.Errorf("%w: DID %s is deactivated", ErrStatusRevoked, latest.State.ID)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		return res, ErrInvalidSignature
	}
	pae := DSSEPAE(env.PayloadType, payload)
	for _, vm := range latest.State.VerificationMethod {
		if pub, _, ok := parseEd25519Key(vm.PublicKeyHex); ok && ed25519.Verify(pub, pae, sigBytes) {
			res.TrustedByNode = true
			res.Status = "valid"
			res.ValidUntil = now.Add(24 * time.Hour)
			return res, nil
		}
	}
	return res, ErrInvalidSignature
}
