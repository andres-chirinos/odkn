package validator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
)

var (
	forbiddenCLIShellRe = regexp.MustCompile(`^(sh|bash|zsh|cmd|powershell)(\.exe)?$`)
	ociDigestRe         = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	forbiddenCLIKeys    = []string{"env_allowlist", "secret_ref", "env", "binary_sha256"}
)

func validateAccessAndGovernanceFS(
	bundleFS fs.FS,
	concepts []okf.ConceptEntry,
	conceptTLPByID map[string]string,
	accessSchema *jsonschema.Schema,
	policySchema *jsonschema.Schema,
	manifestSchema *jsonschema.Schema,
) []odkn.Finding {
	var findings []odkn.Finding

	knownConcepts := make(map[string]okf.ConceptEntry, len(concepts))
	for _, c := range concepts {
		knownConcepts[c.ConceptID] = c

		policyPath := path.Join(".odkn/policy", c.ConceptID+".policy.json")
		_, policyErr := fs.Stat(bundleFS, policyPath)
		hasPolicy := policyErr == nil

		accessPath := path.Join(".odkn/access", c.ConceptID+".access.json")
		if rawAccess, err := fs.ReadFile(bundleFS, accessPath); err == nil {
			findings = append(findings, validateConceptAccess(bundleFS, c, accessPath, rawAccess, hasPolicy, accessSchema)...)
		}

		if hasPolicy {
			if rawPolicy, err := fs.ReadFile(bundleFS, policyPath); err == nil {
				findings = append(findings, validateConceptPolicy(bundleFS, c, policyPath, rawPolicy, policySchema, conceptTLPByID[c.ConceptID])...)
			}
		}
	}

	findings = append(findings, detectOrphanDescriptors(bundleFS, knownConcepts)...)
	findings = append(findings, validateManifestFile(bundleFS, manifestSchema)...)
	return findings
}

func validateConceptAccess(
	bundleFS fs.FS,
	c okf.ConceptEntry,
	accessPath string,
	raw []byte,
	hasPolicy bool,
	schema *jsonschema.Schema,
) []odkn.Finding {
	var findings []odkn.Finding

	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return append(findings, odkn.Finding{
			Code:      "ODKN-E010",
			Subcode:   "ACCESS_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      accessPath,
			Message:   fmt.Sprintf("invalid JSON in access descriptor: %v", err),
		})
	}

	if schema != nil {
		if err := schema.Validate(generic); err != nil {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E010",
				Subcode:   "ACCESS_SCHEMA_INVALID",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      accessPath,
				Message:   fmt.Sprintf("access descriptor schema validation failed: %v", err),
			})
		}
	}

	// Semantic checks always run even if schema flag was omitted.
	if rootMap, ok := generic.(map[string]any); ok {
		if rawResources, ok := rootMap["resources"].([]any); ok {
			for i, item := range rawResources {
				rm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				for _, forbidden := range forbiddenCLIKeys {
					if _, exists := rm[forbidden]; exists {
						findings = append(findings, odkn.Finding{
							Code:      "ODKN-E010",
							Subcode:   "CLI_FORBIDDEN_FIELD",
							Severity:  odkn.SeverityError,
							ConceptID: c.ConceptID,
							Path:      accessPath,
							Message:   fmt.Sprintf("resources[%d] contains prohibited key %q", i, forbidden),
						})
					}
				}
			}
		}
	}

	var desc odkn.AccessDescriptor
	if err := json.Unmarshal(raw, &desc); err != nil {
		return append(findings, odkn.Finding{
			Code:      "ODKN-E010",
			Subcode:   "ACCESS_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      accessPath,
			Message:   fmt.Sprintf("decode access descriptor: %v", err),
		})
	}

	if desc.ConceptID != c.ConceptID {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E010",
			Subcode:   "ACCESS_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      accessPath,
			Message:   fmt.Sprintf("concept_id %q does not match expected %q", desc.ConceptID, c.ConceptID),
		})
	}

	distRefs, contractRefs := collectXOdknLocators(c)
	needsPolicy := false

	for i, res := range desc.Resources {
		switch res.AccessKind {
		case "tabular-descriptor":
			if res.DistributionRef == "" || !distRefs[res.DistributionRef] {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-E003",
					Subcode:   "ACCESS_REF_INVALID",
					Severity:  odkn.SeverityError,
					ConceptID: c.ConceptID,
					Path:      accessPath,
					Message:   fmt.Sprintf("resources[%d].distribution_ref %q not found in x-odkn.distributions[]", i, res.DistributionRef),
				})
			}
			if res.ContractRef != "" && !contractRefs[res.ContractRef] {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-E003",
					Subcode:   "ACCESS_REF_INVALID",
					Severity:  odkn.SeverityError,
					ConceptID: c.ConceptID,
					Path:      accessPath,
					Message:   fmt.Sprintf("resources[%d].contract_ref %q not found in x-odkn.contracts[]", i, res.ContractRef),
				})
			}
			if res.MaxBytesHint == nil {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-W011",
					Subcode:   "TABULAR_UNBOUNDED_HINT",
					Severity:  odkn.SeverityWarning,
					ConceptID: c.ConceptID,
					Path:      accessPath,
					Message:   fmt.Sprintf("resources[%d] tabular-descriptor omits max_bytes_hint", i),
				})
			}
		case "api-stream":
			if res.Protocol == "openapi-3.1" {
				if res.ContractRef == "" || !contractRefs[res.ContractRef] {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E003",
						Subcode:   "ACCESS_REF_INVALID",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      accessPath,
						Message:   fmt.Sprintf("resources[%d].contract_ref %q not found in x-odkn.contracts[]", i, res.ContractRef),
					})
				}
			}
		case "server-sql":
			needsPolicy = true
		case "cli-sandbox":
			needsPolicy = true
			findings = append(findings, validateCLISandboxResource(c.ConceptID, accessPath, i, res)...)
		}
	}

	if needsPolicy && !hasPolicy {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-W012",
			Subcode:   "PROTECTED_ACCESS_NO_POLICY",
			Severity:  odkn.SeverityWarning,
			ConceptID: c.ConceptID,
			Path:      accessPath,
			Message:   "concept declares server-sql or cli-sandbox without .odkn/policy/<concept_id>.policy.json",
		})
	}

	return findings
}

func validateCLISandboxResource(conceptID, accessPath string, idx int, res odkn.AccessResource) []odkn.Finding {
	var findings []odkn.Finding
	if res.WrapperProvenance != odkn.WrapperProvenanceOfficialCustodian &&
		res.WrapperProvenance != odkn.WrapperProvenanceThirdPartyAdapter {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E010",
			Subcode:   "ACCESS_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: conceptID,
			Path:      accessPath,
			Message:   fmt.Sprintf("resources[%d].wrapper_provenance must be official-custodian or third-party-adapter", idx),
		})
	}
	if forbiddenCLIShellRe.MatchString(strings.ToLower(res.BinaryID)) {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E010",
			Subcode:   "CLI_FORBIDDEN_FIELD",
			Severity:  odkn.SeverityError,
			ConceptID: conceptID,
			Path:      accessPath,
			Message:   fmt.Sprintf("resources[%d].binary_id %q is a prohibited shell binary", idx, res.BinaryID),
		})
	}
	if res.ExecutionMode == "oci-ro" && !ociDigestRe.MatchString(res.ContainerImageDigest) {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E010",
			Subcode:   "ACCESS_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: conceptID,
			Path:      accessPath,
			Message:   fmt.Sprintf("resources[%d] execution_mode oci-ro requires valid sha256 container_image_digest", idx),
		})
	}

	seenDoubleDash := false
	for j, item := range res.ArgvTemplate {
		if !item.IsParam {
			if item.Literal == "--" {
				seenDoubleDash = true
			}
			if forbiddenCLIShellRe.MatchString(strings.ToLower(item.Literal)) {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-E010",
					Subcode:   "CLI_FORBIDDEN_FIELD",
					Severity:  odkn.SeverityError,
					ConceptID: conceptID,
					Path:      accessPath,
					Message:   fmt.Sprintf("resources[%d].argv_template[%d] contains prohibited shell %q", idx, j, item.Literal),
				})
			}
			continue
		}
		if !seenDoubleDash {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E010",
				Subcode:   "CLI_FORBIDDEN_FIELD",
				Severity:  odkn.SeverityError,
				ConceptID: conceptID,
				Path:      accessPath,
				Message:   fmt.Sprintf("resources[%d].argv_template[%d] placeholder %q must appear after '--' separator", idx, j, item.Name),
			})
			break
		}
	}
	return findings
}

func validateConceptPolicy(
	bundleFS fs.FS,
	c okf.ConceptEntry,
	policyPath string,
	raw []byte,
	schema *jsonschema.Schema,
	effectiveTLP string,
) []odkn.Finding {
	var findings []odkn.Finding

	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return append(findings, odkn.Finding{
			Code:      "ODKN-E009",
			Subcode:   "POLICY_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      policyPath,
			Message:   fmt.Sprintf("invalid JSON in governance hint: %v", err),
		})
	}

	if schema != nil {
		if err := schema.Validate(generic); err != nil {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E009",
				Subcode:   "POLICY_SCHEMA_INVALID",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      policyPath,
				Message:   fmt.Sprintf("governance hint schema validation failed: %v", err),
			})
		}
	}

	// Enforce explicit authoritative: false even when schema validation is omitted.
	if rootMap, ok := generic.(map[string]any); ok {
		authVal, exists := rootMap["authoritative"]
		authBool, isBool := authVal.(bool)
		if !exists || !isBool || authBool {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E009",
				Subcode:   "POLICY_AUTHORITATIVE_TRUE",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      policyPath,
				Message:   "governance hint must explicitly declare \"authoritative\": false",
			})
		}
	}

	var hint odkn.GovernanceHint
	if err := json.Unmarshal(raw, &hint); err != nil {
		return append(findings, odkn.Finding{
			Code:      "ODKN-E009",
			Subcode:   "POLICY_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      policyPath,
			Message:   fmt.Sprintf("decode governance hint: %v", err),
		})
	}

	if hint.ConceptID != c.ConceptID {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E009",
			Subcode:   "POLICY_SCHEMA_INVALID",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      policyPath,
			Message:   fmt.Sprintf("concept_id %q does not match expected %q", hint.ConceptID, c.ConceptID),
		})
	}

	if hint.ODRLPolicyRef != nil {
		cleanRef := path.Clean(strings.TrimPrefix(hint.ODRLPolicyRef.Path, "/"))
		if !strings.HasPrefix(cleanRef, ".odkn/policy/") || strings.Contains(hint.ODRLPolicyRef.Path, "..") {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E003",
				Subcode:   "POLICY_REF_INVALID",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      policyPath,
				Message:   fmt.Sprintf("odrl_policy_ref.path %q must stay confined under .odkn/policy/", hint.ODRLPolicyRef.Path),
			})
		} else {
			odrlBytes, err := fs.ReadFile(bundleFS, cleanRef)
			if err != nil {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-E003",
					Subcode:   "POLICY_REF_INVALID",
					Severity:  odkn.SeverityError,
					ConceptID: c.ConceptID,
					Path:      policyPath,
					Message:   fmt.Sprintf("odrl_policy_ref.path %q not found in bundle", cleanRef),
				})
			} else {
				sum := sha256.Sum256(odrlBytes)
				actual := hex.EncodeToString(sum[:])
				if !strings.EqualFold(actual, hint.ODRLPolicyRef.SHA256) {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E005",
						Subcode:   "POLICY_HASH_MISMATCH",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      policyPath,
						Message:   fmt.Sprintf("odrl_policy_ref.sha256 mismatch for %s (declared %s, actual %s)", cleanRef, hint.ODRLPolicyRef.SHA256, actual),
					})
				}
			}
		}
	}

	// ODKN-E012: Cross-consistency between FIRST TLP 2.0 effective classification and Layer 3 policy hints.
	tlpRank := odkn.TLPRank(effectiveTLP)
	isRestrictedTier := hint.AccessTierHint == "L2" || hint.AccessTierHint == "L3"
	isOpenTier := hint.AccessTierHint == "L0" || hint.AccessTierHint == "L1"
	if hint.ClientGuardrails.AllowExternalLLMContext && (isRestrictedTier || tlpRank >= odkn.TLPRank(odkn.TLPGreen)) {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E012",
			Subcode:   "POLICY_LLM_CONTEXT_VIOLATION",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      policyPath,
			Message:   fmt.Sprintf("allow_external_llm_context must be false for tier %q / effective TLP %q", hint.AccessTierHint, effectiveTLP),
		})
	}
	if (tlpRank >= odkn.TLPRank(odkn.TLPAmber) && isOpenTier) || (effectiveTLP == odkn.TLPClear && isRestrictedTier) {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E012",
			Subcode:   "POLICY_TIER_TLP_MISMATCH",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      policyPath,
			Message:   fmt.Sprintf("access_tier_hint %q contradicts effective TLP %q", hint.AccessTierHint, effectiveTLP),
		})
	}

	return findings
}

func collectXOdknLocators(c okf.ConceptEntry) (map[string]bool, map[string]bool) {
	distRefs := map[string]bool{}
	contractRefs := map[string]bool{}
	xodkn, ok := c.Doc.Frontmatter["x-odkn"].(map[string]any)
	if !ok || xodkn == nil {
		return distRefs, contractRefs
	}

	addFromSlice := func(key string, dst map[string]bool) {
		raw, ok := xodkn[key]
		if !ok || raw == nil {
			return
		}
		items, ok := raw.([]any)
		if !ok {
			items = []any{raw}
		}
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			if ref, ok := m["ref"].(string); ok && ref != "" {
				dst[ref] = true
			}
			if p, ok := m["path"].(string); ok && p != "" {
				dst[p] = true
				if norm, err := resolveBundlePath(c.RelPath, p); err == nil {
					dst[norm] = true
				}
			}
		}
	}
	addFromSlice("distributions", distRefs)
	addFromSlice("contracts", contractRefs)
	return distRefs, contractRefs
}

func detectOrphanDescriptors(bundleFS fs.FS, known map[string]okf.ConceptEntry) []odkn.Finding {
	var findings []odkn.Finding
	checkDir := func(dir, suffix string) {
		_ = fs.WalkDir(bundleFS, dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, suffix) {
				return nil
			}
			cid := strings.TrimPrefix(p, dir+"/")
			cid = strings.TrimSuffix(cid, suffix)
			if _, ok := known[cid]; !ok {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-E003",
					Subcode:   "ORPHAN_DESCRIPTOR",
					Severity:  odkn.SeverityError,
					ConceptID: cid,
					Path:      p,
					Message:   fmt.Sprintf("orphan descriptor %s has no matching %s.md concept", p, cid),
				})
			}
			return nil
		})
	}
	checkDir(".odkn/access", ".access.json")
	checkDir(".odkn/policy", ".policy.json")
	return findings
}

func validateManifestFile(bundleFS fs.FS, schema *jsonschema.Schema) []odkn.Finding {
	raw, err := fs.ReadFile(bundleFS, ".odkn/manifest.json")
	if err != nil {
		return nil
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return []odkn.Finding{{
			Code:     "ODKN-E002",
			Severity: odkn.SeverityError,
			Path:     ".odkn/manifest.json",
			Message:  fmt.Sprintf("invalid JSON in .odkn/manifest.json: %v", err),
		}}
	}
	if schema != nil {
		if err := schema.Validate(generic); err != nil {
			return []odkn.Finding{{
				Code:     "ODKN-E002",
				Severity: odkn.SeverityError,
				Path:     ".odkn/manifest.json",
				Message:  fmt.Sprintf("manifest schema validation failed: %v", err),
			}}
		}
	}
	return nil
}
