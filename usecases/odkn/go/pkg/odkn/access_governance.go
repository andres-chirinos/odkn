package odkn

import "encoding/json"

// AttestationRole identifies the authority claim declared inside a DSSE predicate.
type AttestationRole string

const (
	AttestationRoleCustodian AttestationRole = "custodian"
	AttestationRoleCurator   AttestationRole = "curator"
	AttestationRoleObserver  AttestationRole = "observer"
)

// WrapperProvenance identifies whether a cli-sandbox descriptor is custodian-official or a third-party wrapper.
type WrapperProvenance string

const (
	WrapperProvenanceOfficialCustodian  WrapperProvenance = "official-custodian"
	WrapperProvenanceThirdPartyAdapter  WrapperProvenance = "third-party-adapter"
)

// Flat signer role constants used in NodeProviderOverride.Roles in trust_providers.yaml.
const (
	RoleConceptSigner     = "concept_signer"
	RoleBundleMaintainer  = "bundle_maintainer"
	RoleOpsSigner         = "ops_signer"
	RoleGovernanceSigner  = "governance_signer"
	RoleCLIExecutorSigner = "cli_executor_signer"
)

// ArgvTemplateItem represents either a literal CLI argument string or a typed placeholder object.
type ArgvTemplateItem struct {
	Literal string   `json:"-"`
	Name    string   `json:"name,omitempty"`
	Pattern string   `json:"pattern,omitempty"`
	Enum    []string `json:"enum,omitempty"`
	IsParam bool     `json:"-"`
}

// UnmarshalJSON decodes either a JSON string literal or a typed placeholder object.
func (a *ArgvTemplateItem) UnmarshalJSON(data []byte) error {
	var lit string
	if err := json.Unmarshal(data, &lit); err == nil {
		a.Literal = lit
		a.IsParam = false
		return nil
	}
	type placeholderAlias struct {
		Name    string   `json:"name"`
		Pattern string   `json:"pattern,omitempty"`
		Enum    []string `json:"enum,omitempty"`
	}
	var p placeholderAlias
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	a.Name = p.Name
	a.Pattern = p.Pattern
	a.Enum = p.Enum
	a.IsParam = true
	return nil
}

// MarshalJSON encodes either a JSON string literal or a typed placeholder object.
func (a ArgvTemplateItem) MarshalJSON() ([]byte, error) {
	if !a.IsParam {
		return json.Marshal(a.Literal)
	}
	type placeholderAlias struct {
		Name    string   `json:"name"`
		Pattern string   `json:"pattern,omitempty"`
		Enum    []string `json:"enum,omitempty"`
	}
	return json.Marshal(placeholderAlias{
		Name:    a.Name,
		Pattern: a.Pattern,
		Enum:    a.Enum,
	})
}

// AccessResource models one entry inside .odkn/access/<concept_id>.access.json.
type AccessResource struct {
	ID                   string             `json:"id"`
	AccessKind           string             `json:"access_kind"`
	DistributionRef      string             `json:"distribution_ref,omitempty"`
	ContractRef          string             `json:"contract_ref,omitempty"`
	ConnectorID          string             `json:"connector_id"`
	MaxBytesHint         *int64             `json:"max_bytes_hint,omitempty"`
	Protocol             string             `json:"protocol,omitempty"`
	EndpointURI          string             `json:"endpoint_uri,omitempty"`
	Dialect              string             `json:"dialect,omitempty"`
	MaxRowsHint          *int64             `json:"max_rows_hint,omitempty"`
	MCPServerURI         string             `json:"mcp_server_uri,omitempty"`
	ReadOnly             *bool              `json:"read_only,omitempty"`
	WrapperProvenance    WrapperProvenance  `json:"wrapper_provenance,omitempty"`
	ExecutionMode        string             `json:"execution_mode,omitempty"`
	BinaryID             string             `json:"binary_id,omitempty"`
	ContainerImageDigest string             `json:"container_image_digest,omitempty"`
	ArgvTemplate         []ArgvTemplateItem `json:"argv_template,omitempty"`
	NetworkMode          string             `json:"network_mode,omitempty"`
	OutputFormat         string             `json:"output_format,omitempty"`
}

// AccessDescriptor models .odkn/access/<concept_id>.access.json (Layer 2).
type AccessDescriptor struct {
	SchemaVersion string           `json:"schema_version"`
	ConceptID     string           `json:"concept_id"`
	Resources     []AccessResource `json:"resources"`
}

// ClientGuardrails models client-side fail-closed LLM and personal data guardrails.
type ClientGuardrails struct {
	AllowExternalLLMContext bool `json:"allow_external_llm_context"`
	HasPersonalData         bool `json:"has_personal_data"`
}

// ODRLPolicyRef points to an intact standard W3C ODRL 2.2 + DPV 2.1 JSON-LD file.
type ODRLPolicyRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// EnforcementContract points to the authoritative external PEP/PDP and HTTP challenge profile.
type EnforcementContract struct {
	PDPURI            string   `json:"pdp_uri"`
	AuthSchemes       []string `json:"auth_schemes"`
	ChallengeContract string   `json:"challenge_contract"`
}

// GovernanceHint models .odkn/policy/<concept_id>.policy.json (Layer 3).
type GovernanceHint struct {
	SchemaVersion    string               `json:"schema_version"`
	ConceptID        string               `json:"concept_id"`
	Authoritative    bool                 `json:"authoritative"`
	AccessTierHint   string               `json:"access_tier_hint"`
	ClientGuardrails ClientGuardrails     `json:"client_guardrails"`
	ODRLPolicyRef    *ODRLPolicyRef       `json:"odrl_policy_ref,omitempty"`
	Enforcement      *EnforcementContract `json:"enforcement,omitempty"`
}

// ManifestArtifactRef records a relative .odkn/ path and its sha256 digest in .odkn/manifest.json.
type ManifestArtifactRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ManifestAttestationRef records a .sig.json path, digest, and declared attestation_roles[] in .odkn/manifest.json.
type ManifestAttestationRef struct {
	Kind             string   `json:"kind"`
	Path             string   `json:"path"`
	SHA256           string   `json:"sha256"`
	AttestationRoles []string `json:"attestation_roles"`
}

// ManifestConcept summarizes all .odkn/ artifacts for one concept in .odkn/manifest.json.
type ManifestConcept struct {
	ConceptID    string                   `json:"concept_id"`
	Access       *ManifestArtifactRef     `json:"access"`
	Policy       *ManifestArtifactRef     `json:"policy"`
	Origins      *ManifestArtifactRef     `json:"origins"`
	Attestations []ManifestAttestationRef `json:"attestations"`
}

// Manifest models .odkn/manifest.json and optional HTTP alias .well-known/odkn.json.
type Manifest struct {
	SchemaVersion string            `json:"schema_version"`
	GeneratedAt   string            `json:"generated_at"`
	Concepts      []ManifestConcept `json:"concepts"`
}
