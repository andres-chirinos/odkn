package odkn

import (
	"encoding/json"
	"sort"
	"time"
)

// Severity represents the diagnostic severity of a validation finding.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// Finding is a deterministic validation or verification diagnostic.
type Finding struct {
	Code      string   `json:"code"`
	Subcode   string   `json:"subcode,omitempty"`
	Severity  Severity `json:"severity"`
	ConceptID string   `json:"concept_id,omitempty"`
	Path      string   `json:"path,omitempty"`
	Message   string   `json:"message"`
}

// SortFindings sorts diagnostics deterministically by (Path, Code, Subcode, Severity, Message).
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Subcode != b.Subcode {
			return a.Subcode < b.Subcode
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		return a.Message < b.Message
	})
}

// DriftStatus defines the allowed drift states for refs/heads/odkn-drift.
type DriftStatus string

const (
	DriftOK                DriftStatus = "ok"
	DriftDrifted           DriftStatus = "drifted"
	DriftNetworkError      DriftStatus = "network_error"
	DriftSkippedDeprecated DriftStatus = "skipped_deprecated"
	DriftUnknown           DriftStatus = "unknown"
)

// RangeProbe records bounded partial HTTP Range reads.
type RangeProbe struct {
	Format    string `json:"format"`
	ByteRange string `json:"byte_range,omitempty"`
	BytesRead int64  `json:"bytes_read"`
}

// DistributionDrift records observed state for a single remote distribution.
type DistributionDrift struct {
	TargetRef    string      `json:"target_ref"`
	TargetSHA256 *string     `json:"target_sha256"`
	ProbeSHA256  *string     `json:"probe_sha256"`
	ETag         *string     `json:"etag"`
	RangeProbe   *RangeProbe `json:"range_probe,omitempty"`
}

// DriftRecord is persisted per concept in refs/heads/odkn-drift (<concept_id>.json).
type DriftRecord struct {
	ConceptID      string              `json:"concept_id"`
	CheckedAt      string              `json:"checked_at"`
	Status         DriftStatus         `json:"status"`
	EvidenceClass  string              `json:"evidence_class"`
	Distributions  []DistributionDrift `json:"distributions"`
	TlogReceipt    map[string]any      `json:"tlog_receipt,omitempty"`
	TLSNotaryProof *string             `json:"tlsnotary_proof,omitempty"`
	Summary        *string             `json:"summary,omitempty"`
}

// RunHeartbeat is persisted in refs/heads/odkn-drift/_run.json on every CI run.
type RunHeartbeat struct {
	RunAt           string `json:"run_at"`
	GitMainSHA      string `json:"git_main_sha"`
	ConceptsChecked int    `json:"concepts_checked"`
	DriftedCount    int    `json:"drifted_count"`
	ErrorCount      int    `json:"error_count"`
}

// AttestationEntry represents one signature envelope inside a multi-signature .sig.json file.
type AttestationEntry struct {
	ProviderID string          `json:"provider_id"`
	MediaType  string          `json:"mediaType"`
	Envelope   json.RawMessage `json:"envelope,omitempty"`
	Bundle     json.RawMessage `json:"bundle,omitempty"`
	JWT        string          `json:"jwt,omitempty"`
	TSAToken   *string         `json:"tsa_token,omitempty"`
	RekorEntry json.RawMessage `json:"rekor_entry,omitempty"`
}

// ConceptAttestationFile is the top-level container in .odkn/attestations/concepts/<concept_id>.sig.json.
type ConceptAttestationFile struct {
	SchemaVersion string             `json:"schema_version"`
	ConceptID     string             `json:"concept_id"`
	Attestations  []AttestationEntry `json:"attestations"`
}

// IndexAttestation covers root index.md trust policy and prefixes.
type IndexAttestation struct {
	SchemaVersion string           `json:"schema_version"`
	Attestation   AttestationEntry `json:"attestation"`
}

// SnapshotConceptAnchor pins the container file hash of a concept attestation at pack/release time.
type SnapshotConceptAnchor struct {
	FileSHA256 string `json:"file_sha256"`
}

// SnapshotAttestation pins all concept attestations at release time to prevent rollback in tarballs.
type SnapshotAttestation struct {
	SchemaVersion string           `json:"schema_version"`
	ExpiresAt     string           `json:"expires_at"`
	Attestation   AttestationEntry `json:"attestation"`
}

// OriginProof represents an offline cooperative publisher proof in .odkn/origins/<concept_id>.origin.json.
type OriginProof struct {
	OriginType    string          `json:"origin_type"`
	TargetRef     string          `json:"target_ref"`
	SubjectDigest string          `json:"subject_digest"`
	VerifiedAt    string          `json:"verified_at"`
	ProviderID    string          `json:"provider_id"`
	Proof         json.RawMessage `json:"proof"`
}

// ProviderCID is the W3C Controlled Identifier v1.0 document for a verification provider.
type ProviderCID struct {
	ID                 string           `json:"id"`
	Controller         string           `json:"controller,omitempty"`
	VerificationMethod []map[string]any `json:"verificationMethod,omitempty"`
	AssertionMethod    []any            `json:"assertionMethod,omitempty"`
	XODKNProvider      map[string]any   `json:"x-odkn-provider,omitempty"`
}

// AttributionResult is returned offline by VerificationProvider.Verify.
type AttributionResult struct {
	ProviderID    string    `json:"provider_id"`
	SubjectID     string    `json:"subject_id"`
	EntityType    string    `json:"entity_type"` // individual | institution | automation
	Status        string    `json:"status"`      // valid | expired | revoked | suspended | unknown_stale
	TrustedByNode bool      `json:"trusted_by_node"`
	Roles         []string  `json:"roles,omitempty"`
	ValidUntil    time.Time `json:"-"`
}

// ObservedAttestation summarizes external drift observations for MCP responses.
type ObservedAttestation struct {
	EvidenceClass string              `json:"evidence_class"`
	CheckedAt     string              `json:"checked_at"`
	Distributions []DistributionDrift `json:"distributions"`
}

// VerificationReport is the MCP and validator trust projection for a concept.
type VerificationReport struct {
	ConceptID             string               `json:"concept_id"`
	TrustTier             string               `json:"trust_tier"`
	IsStale               bool                 `json:"is_stale"`
	CryptoTier            string               `json:"crypto_tier"`
	CryptoVerified        bool                 `json:"crypto_verified"`
	OriginVerified        bool                 `json:"origin_verified"`
	ObservedAttestation   *ObservedAttestation `json:"observed_attestation"`
	DriftStatus           DriftStatus          `json:"drift_status"`
	TrustSnapshotSyncedAt *string              `json:"trust_snapshot_synced_at"`
	VerifiedAttributions  []AttributionResult  `json:"verified_attributions"`
	Diagnostics           []Finding            `json:"diagnostics"`
}

// NodeProviderOverride configures node-local trust and signer roles in ~/.config/odkn/trust_providers.yaml.
type NodeProviderOverride struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	EntityType string   `yaml:"entity_type,omitempty" json:"entity_type,omitempty"`
	Roles      []string `yaml:"roles,omitempty" json:"roles,omitempty"`
	PublicKeys []string `yaml:"public_keys,omitempty" json:"public_keys,omitempty"`
	Revoked    []string `yaml:"revoked,omitempty" json:"revoked,omitempty"`
	RootSHA256 string   `yaml:"root_sha256,omitempty" json:"root_sha256,omitempty"`
}

// NodeTrustConfig is loaded from ~/.config/odkn/trust_providers.yaml.
type NodeTrustConfig struct {
	RegistryURL string                          `yaml:"registry_url,omitempty" json:"registry_url,omitempty"`
	RootSHA256  string                          `yaml:"root_sha256,omitempty" json:"root_sha256,omitempty"`
	Providers   map[string]NodeProviderOverride `yaml:"providers,omitempty" json:"providers,omitempty"`
	Custodians  map[string]string               `yaml:"custodians,omitempty" json:"custodians,omitempty"`
}
