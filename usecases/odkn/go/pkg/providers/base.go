package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

const (
	MediaTypeDSSE          = "application/vnd.dsse.envelope.v1+json"
	MediaTypeSigstoreV03   = "application/vnd.dev.sigstore.bundle.v0.3+json"
	MediaTypeVCJWT         = "application/vc+jwt"
	InTotoPayloadType      = "application/vnd.in-toto+json"
	PredicateConceptV03    = "https://odkn.org/attestation/v0.3"
	PredicateIndexV03      = "https://odkn.org/index-attestation/v0.3"
	PredicateSnapshotV03   = "https://odkn.org/snapshot-attestation/v0.3"
)

var (
	ErrInvalidEnvelope    = errors.New("invalid attestation envelope")
	ErrInvalidSignature   = errors.New("cryptographic signature verification failed")
	ErrProviderNotTrusted = errors.New("provider or key not trusted by node")
	ErrStatusRevoked      = errors.New("attestation revoked or suspended")
	ErrStatusExpired      = errors.New("attestation or trust root expired")
)

// DSSEEnvelope is the standard DSSE v1.0 JSON envelope.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// DSSESignature holds one signature inside a DSSEEnvelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// DSSEPAE computes the canonical DSSE v1.0 Pre-Authentication Encoding.
func DSSEPAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, prefix...)
	out = append(out, payload...)
	return out
}

// ParseDSSE decodes a raw JSON DSSE envelope and returns the envelope plus decoded payload bytes.
func ParseDSSE(raw json.RawMessage) (*DSSEEnvelope, []byte, error) {
	var env DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if env.PayloadType == "" || env.Payload == "" || len(env.Signatures) == 0 {
		return nil, nil, fmt.Errorf("%w: missing payloadType, payload, or signatures", ErrInvalidEnvelope)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		payload, err = base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid base64 payload", ErrInvalidEnvelope)
		}
	}
	return &env, payload, nil
}

// VerificationProvider is the pluggable offline-first verification interface.
// Sync runs strictly out-of-band during `odkn trust sync`; Verify MUST be 100% offline in memory.
type VerificationProvider interface {
	ID() string
	Sync(ctx context.Context, cacheDir string, client *httpclient.SafeClient) error
	Verify(att odkn.AttestationEntry, trustFS fs.FS, nodeCfg *odkn.NodeTrustConfig, now time.Time) (odkn.AttributionResult, error)
}
