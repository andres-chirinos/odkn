package attestation

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
	"github.com/open-knowledge-format/odkn/pkg/providers"
)

// SignArtifactOptions configures signing Layer 2 (.odkn/access/) or Layer 3 (.odkn/policy/) artifacts.
type SignArtifactOptions struct {
	ProviderID       string
	KeyID            string
	PrivateKey       ed25519.PrivateKey
	AttestationRole  odkn.AttestationRole // custodian | curator | observer
	Generation       int
	SupersedesDigest *string
	Now              time.Time
}

// SignAccessEd25519 signs .odkn/access/<concept_id>.access.json into .odkn/attestations/access/<concept_id>.sig.json.
func SignAccessEd25519(bundleRoot, conceptID string, opts SignArtifactOptions) (string, error) {
	if err := okf.ValidateConceptID(conceptID); err != nil {
		return "", err
	}
	accessRel := path.Join(".odkn/access", conceptID+".access.json")
	sigRel := path.Join(".odkn/attestations/access", conceptID+".sig.json")
	return signLayerArtifactEd25519(bundleRoot, conceptID, accessRel, nil, sigRel, providers.PredicateAccessV03, "access-descriptor", opts)
}

// SignPolicyEd25519 signs .odkn/policy/<concept_id>.policy.json (and optional .odrl.jsonld) into .odkn/attestations/policy/<concept_id>.sig.json.
func SignPolicyEd25519(bundleRoot, conceptID string, opts SignArtifactOptions) (string, error) {
	if err := okf.ValidateConceptID(conceptID); err != nil {
		return "", err
	}
	policyRel := path.Join(".odkn/policy", conceptID+".policy.json")
	sigRel := path.Join(".odkn/attestations/policy", conceptID+".sig.json")

	var extraPaths []string
	root, err := os.OpenRoot(bundleRoot)
	if err != nil {
		return "", err
	}
	rawPolicy, err := fs.ReadFile(root.FS(), policyRel)
	root.Close()
	if err != nil {
		return "", fmt.Errorf("read policy %s: %w", policyRel, err)
	}
	var hint odkn.GovernanceHint
	if err := json.Unmarshal(rawPolicy, &hint); err == nil && hint.ODRLPolicyRef != nil && hint.ODRLPolicyRef.Path != "" {
		cleanODRL := path.Clean(strings.TrimPrefix(hint.ODRLPolicyRef.Path, "/"))
		extraPaths = append(extraPaths, cleanODRL)
	}
	return signLayerArtifactEd25519(bundleRoot, conceptID, policyRel, extraPaths, sigRel, providers.PredicatePolicyV03, "governance-hint", opts)
}

func signLayerArtifactEd25519(
	bundleRoot, conceptID, primaryRel string,
	extraRels []string,
	sigRel, predicateType, artifactKind string,
	opts SignArtifactOptions,
) (string, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if opts.ProviderID == "" {
		opts.ProviderID = "localpubkey"
	}
	if opts.AttestationRole == "" {
		opts.AttestationRole = odkn.AttestationRoleCurator
	}
	if opts.Generation < 1 {
		opts.Generation = 1
	}

	root, err := os.OpenRoot(bundleRoot)
	if err != nil {
		return "", err
	}
	defer root.Close()

	rawPrimary, err := fs.ReadFile(root.FS(), primaryRel)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", primaryRel, err)
	}
	subjects := []InTotoSubject{{
		Name:   primaryRel,
		Digest: map[string]string{"sha256": sha256Hex(rawPrimary)},
	}}
	for _, rel := range extraRels {
		b, err := fs.ReadFile(root.FS(), rel)
		if err != nil {
			return "", fmt.Errorf("read referenced artifact %s: %w", rel, err)
		}
		subjects = append(subjects, InTotoSubject{
			Name:   rel,
			Digest: map[string]string{"sha256": sha256Hex(b)},
		})
	}

	stmt := InTotoStatement{
		Type:          "https://in-toto.io/Statement/v1",
		Subject:       subjects,
		PredicateType: predicateType,
		Predicate: map[string]any{
			"concept_id":        conceptID,
			"artifact_kind":     artifactKind,
			"attestation_role":  string(opts.AttestationRole),
			"signed_at":         now.UTC().Format(time.RFC3339),
			"provider_id":       opts.ProviderID,
			"generation":        opts.Generation,
			"supersedes_digest": opts.SupersedesDigest,
		},
	}

	entry, err := signStatementDSSE(stmt, opts.ProviderID, opts.KeyID, opts.PrivateKey)
	if err != nil {
		return "", err
	}

	sigFullPath := filepath.Join(bundleRoot, filepath.FromSlash(sigRel))
	var container odkn.ConceptAttestationFile
	if existing, err := os.ReadFile(sigFullPath); err == nil {
		_ = json.Unmarshal(existing, &container)
	}
	container.SchemaVersion = "0.3"
	container.ConceptID = conceptID
	container.Attestations = append(container.Attestations, entry)

	if err := os.MkdirAll(filepath.Dir(sigFullPath), 0o755); err != nil {
		return "", err
	}
	out, err := json.MarshalIndent(container, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(sigFullPath, append(out, '\n'), 0o644); err != nil {
		return "", err
	}
	return sigRel, nil
}

// GenerateManifest produces a deterministic .odkn/manifest.json inventory for all concepts and .odkn/ artifacts.
func GenerateManifest(bundleFS fs.FS, now time.Time) ([]byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	concepts, err := okf.WalkConceptsFS(bundleFS)
	if err != nil {
		return nil, err
	}
	sort.Slice(concepts, func(i, j int) bool { return concepts[i].ConceptID < concepts[j].ConceptID })

	m := odkn.Manifest{
		SchemaVersion: "0.3",
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		Concepts:      make([]odkn.ManifestConcept, 0, len(concepts)),
	}

	for _, c := range concepts {
		mc := odkn.ManifestConcept{
			ConceptID:    c.ConceptID,
			Attestations: []odkn.ManifestAttestationRef{},
		}
		if ref := statArtifactRef(bundleFS, path.Join(".odkn/access", c.ConceptID+".access.json")); ref != nil {
			mc.Access = ref
		}
		if ref := statArtifactRef(bundleFS, path.Join(".odkn/policy", c.ConceptID+".policy.json")); ref != nil {
			mc.Policy = ref
		}
		if ref := statArtifactRef(bundleFS, path.Join(".odkn/origins", c.ConceptID+".origin.json")); ref != nil {
			mc.Origins = ref
		}
		for _, spec := range []struct {
			kind string
			dir  string
		}{
			{"concept", ".odkn/attestations/concepts"},
			{"access", ".odkn/attestations/access"},
			{"policy", ".odkn/attestations/policy"},
		} {
			sigPath := path.Join(spec.dir, c.ConceptID+".sig.json")
			raw, err := fs.ReadFile(bundleFS, sigPath)
			if err != nil {
				continue
			}
			roles := extractAttestationRoles(raw)
			mc.Attestations = append(mc.Attestations, odkn.ManifestAttestationRef{
				Kind:             spec.kind,
				Path:             sigPath,
				SHA256:           sha256Hex(raw),
				AttestationRoles: roles,
			})
		}
		m.Concepts = append(m.Concepts, mc)
	}

	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func statArtifactRef(bundleFS fs.FS, rel string) *odkn.ManifestArtifactRef {
	raw, err := fs.ReadFile(bundleFS, rel)
	if err != nil {
		return nil
	}
	return &odkn.ManifestArtifactRef{
		Path:   rel,
		SHA256: sha256Hex(raw),
	}
}

func extractAttestationRoles(rawSig []byte) []string {
	var container odkn.ConceptAttestationFile
	if json.Unmarshal(rawSig, &container) != nil {
		return []string{}
	}
	seen := map[string]struct{}{}
	var roles []string
	for _, att := range container.Attestations {
		if att.MediaType != providers.MediaTypeDSSE {
			continue
		}
		_, payload, err := providers.ParseDSSE(att.Envelope)
		if err != nil {
			continue
		}
		var stmt InTotoStatement
		if json.Unmarshal(payload, &stmt) != nil {
			continue
		}
		if r, ok := stmt.Predicate["attestation_role"].(string); ok && r != "" {
			if _, exists := seen[r]; !exists {
				seen[r] = struct{}{}
				roles = append(roles, r)
			}
		}
	}
	sort.Strings(roles)
	if roles == nil {
		return []string{}
	}
	return roles
}

func hashFilesUnder(bundleFS fs.FS, dir, suffix string) map[string]string {
	out := map[string]string{}
	_ = fs.WalkDir(bundleFS, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, suffix) {
			return nil
		}
		if raw, rerr := fs.ReadFile(bundleFS, p); rerr == nil {
			out[p] = sha256Hex(raw)
		}
		return nil
	})
	return out
}

func verifySnapshotLayerAnchors(bundleFS fs.FS, pred map[string]any, res *VerifyResult) {
	if msha, ok := pred["manifest_sha256"].(string); ok && msha != "" {
		if raw, err := fs.ReadFile(bundleFS, ".odkn/manifest.json"); err == nil {
			if sha256Hex(raw) != msha {
				res.BundleFindings = append(res.BundleFindings, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIG_ROLLBACK_DETECTED", Severity: odkn.SeverityError,
					Path: ".odkn/manifest.json", Message: "manifest.json digest differs from snapshot.sig.json anchor",
				})
			}
		}
	}
	for _, key := range []string{"access_files", "policy_files", "access_attestations", "policy_attestations"} {
		anchorMap, ok := pred[key].(map[string]any)
		if !ok {
			continue
		}
		for p, v := range anchorMap {
			expected, ok := v.(string)
			if !ok || expected == "" {
				continue
			}
			raw, err := fs.ReadFile(bundleFS, p)
			if err != nil || sha256Hex(raw) != expected {
				res.BundleFindings = append(res.BundleFindings, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIG_ROLLBACK_DETECTED", Severity: odkn.SeverityError,
					Path: p, Message: fmt.Sprintf("%s digest differs from snapshot.sig.json %s anchor", p, key),
				})
			}
		}
	}
}

func verifyAccessAndPolicyLayers(
	bundleFS fs.FS,
	concepts []okf.ConceptEntry,
	reg *providers.Registry,
	trustFS fs.FS,
	opts VerifyOptions,
	strictSigned bool,
	now time.Time,
	res *VerifyResult,
) {
	res.AccessReports = map[string]*odkn.VerificationReport{}
	res.PolicyReports = map[string]*odkn.VerificationReport{}
	res.DegradedLayers = map[string]map[string]string{}

	for _, c := range concepts {
		publishers := extractConceptPublishers(c.Doc.Frontmatter)

		// Verify Layer 2 (.odkn/access/<concept_id>.access.json).
		accessRel := path.Join(".odkn/access", c.ConceptID+".access.json")
		if rawAccess, err := fs.ReadFile(bundleFS, accessRel); err == nil {
			reqRole := odkn.RoleOpsSigner
			var desc odkn.AccessDescriptor
			if json.Unmarshal(rawAccess, &desc) == nil {
				for _, r := range desc.Resources {
					if r.AccessKind == "cli-sandbox" {
						reqRole = odkn.RoleCLIExecutorSigner
						break
					}
				}
			}
			rep := verifySingleLayerArtifact(
				bundleFS, c.ConceptID, accessRel, nil,
				path.Join(".odkn/attestations/access", c.ConceptID+".sig.json"),
				providers.PredicateAccessV03, reqRole, publishers,
				reg, trustFS, opts, strictSigned, now,
			)
			res.AccessReports[c.ConceptID] = rep
			if hasE007(rep.Diagnostics) {
				if res.DegradedLayers[c.ConceptID] == nil {
					res.DegradedLayers[c.ConceptID] = map[string]string{}
				}
				res.DegradedLayers[c.ConceptID]["access"] = "ODKN-E007"
			}
		}

		// Verify Layer 3 (.odkn/policy/<concept_id>.policy.json).
		policyRel := path.Join(".odkn/policy", c.ConceptID+".policy.json")
		if rawPolicy, err := fs.ReadFile(bundleFS, policyRel); err == nil {
			var extraPaths []string
			var hint odkn.GovernanceHint
			if json.Unmarshal(rawPolicy, &hint) == nil && hint.ODRLPolicyRef != nil && hint.ODRLPolicyRef.Path != "" {
				extraPaths = append(extraPaths, path.Clean(strings.TrimPrefix(hint.ODRLPolicyRef.Path, "/")))
			}
			rep := verifySingleLayerArtifact(
				bundleFS, c.ConceptID, policyRel, extraPaths,
				path.Join(".odkn/attestations/policy", c.ConceptID+".sig.json"),
				providers.PredicatePolicyV03, odkn.RoleGovernanceSigner, publishers,
				reg, trustFS, opts, strictSigned, now,
			)
			res.PolicyReports[c.ConceptID] = rep
			if hasE007(rep.Diagnostics) {
				if res.DegradedLayers[c.ConceptID] == nil {
					res.DegradedLayers[c.ConceptID] = map[string]string{}
				}
				res.DegradedLayers[c.ConceptID]["policy"] = "ODKN-E007"
			}
		}
	}
}

func verifySingleLayerArtifact(
	bundleFS fs.FS,
	conceptID, primaryRel string,
	extraRels []string,
	sigRel, expectedPredicateType, requiredRole string,
	publishers []string,
	reg *providers.Registry,
	trustFS fs.FS,
	opts VerifyOptions,
	strictSigned bool,
	now time.Time,
) *odkn.VerificationReport {
	rep := &odkn.VerificationReport{
		ConceptID:            conceptID,
		CryptoTier:           "unsigned",
		CryptoVerified:       false,
		VerifiedAttributions: []odkn.AttributionResult{},
		Diagnostics:          []odkn.Finding{},
	}

	rawSig, err := fs.ReadFile(bundleFS, sigRel)
	if err != nil {
		if strictSigned {
			rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
				Code: "ODKN-E008", Subcode: "ATTESTATION_MISSING_STRICT", Severity: odkn.SeverityError,
				ConceptID: conceptID, Path: sigRel, Message: "missing layer attestation under strict policy",
			})
		}
		return rep
	}

	var container odkn.ConceptAttestationFile
	if err := json.Unmarshal(rawSig, &container); err != nil {
		rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
			Code: "ODKN-E007", Subcode: "SIG_INVALID_CRYPTO", Severity: odkn.SeverityError,
			ConceptID: conceptID, Path: sigRel, Message: fmt.Sprintf("invalid attestation JSON: %v", err),
		})
		return rep
	}

	expectedSubjects := map[string]string{}
	if rawPrimary, err := fs.ReadFile(bundleFS, primaryRel); err == nil {
		expectedSubjects[primaryRel] = sha256Hex(rawPrimary)
	}
	for _, rel := range extraRels {
		if b, err := fs.ReadFile(bundleFS, rel); err == nil {
			expectedSubjects[rel] = sha256Hex(b)
		}
	}

	bestTier := "unsigned"
	for _, att := range container.Attestations {
		stmt, attr, vErr := verifyEntry(att, reg, trustFS, opts.NodeConfig, now)
		rep.VerifiedAttributions = append(rep.VerifiedAttributions, attr)

		if vErr != nil {
			if attr.TrustedByNode || strictSigned {
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIG_INVALID_CRYPTO", Severity: odkn.SeverityError,
					ConceptID: conceptID, Path: sigRel, Message: vErr.Error(),
				})
			} else {
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-W010", Subcode: "SIGNER_UNAUTHORIZED", Severity: odkn.SeverityWarning,
					ConceptID: conceptID, Path: sigRel, Message: vErr.Error(),
				})
			}
			continue
		}

		if stmt == nil || stmt.PredicateType != expectedPredicateType {
			rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
				Code: "ODKN-E007", Subcode: "SIG_INVALID_CRYPTO", Severity: odkn.SeverityError,
				ConceptID: conceptID, Path: sigRel, Message: fmt.Sprintf("unexpected predicateType %q", stmt.PredicateType),
			})
			continue
		}

		// Verify subject[] digests.
		subjMap := map[string]string{}
		for _, s := range stmt.Subject {
			subjMap[s.Name] = s.Digest["sha256"]
		}
		subjectOK := true
		for name, expectedHash := range expectedSubjects {
			actualHash, ok := subjMap[name]
			if !ok {
				subjectOK = false
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIG_ASSET_OMITTED", Severity: odkn.SeverityError,
					ConceptID: conceptID, Path: sigRel, Message: fmt.Sprintf("subject %s omitted from attestation", name),
				})
			} else if !strings.EqualFold(actualHash, expectedHash) {
				subjectOK = false
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIG_ASSET_MISMATCH", Severity: odkn.SeverityError,
					ConceptID: conceptID, Path: sigRel, Message: fmt.Sprintf("subject %s digest mismatch", name),
				})
			}
		}

		// Check revocation / expiration.
		if attr.Status == "revoked" || attr.Status == "suspended" {
			rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
				Code: "ODKN-E007", Subcode: "SIG_REVOKED_OR_SUSPENDED", Severity: odkn.SeverityError,
				ConceptID: conceptID, Path: sigRel, Message: "signer credential revoked or suspended",
			})
			continue
		}

		// Validate attestation_role: custodian against NodeTrustConfig.Custodians[publisherKey].
		if roleStr, _ := stmt.Predicate["attestation_role"].(string); roleStr == string(odkn.AttestationRoleCustodian) {
			if !matchesAuthorizedCustodian(publishers, attr.SubjectID, opts.NodeConfig) {
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-E007", Subcode: "AUTHORITY_CLAIM_UNAUTHORIZED", Severity: odkn.SeverityError,
					ConceptID: conceptID, Path: sigRel,
					Message: fmt.Sprintf("signer %q claimed attestation_role custodian without custodian mapping for concept publisher", attr.SubjectID),
				})
				continue
			}
		}

		// Validate required flat technical role in NodeProviderOverride.Roles[].
		if requiredRole != "" && !hasRole(attr.Roles, requiredRole) {
			if strictSigned || opts.MinTrust == "production" || opts.MinTrust == "regulated" {
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIGNER_UNAUTHORIZED", Severity: odkn.SeverityError,
					ConceptID: conceptID, Path: sigRel,
					Message: fmt.Sprintf("signer %q lacks required role %q", attr.SubjectID, requiredRole),
				})
			} else {
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-W010", Subcode: "SIGNER_UNAUTHORIZED", Severity: odkn.SeverityWarning,
					ConceptID: conceptID, Path: sigRel,
					Message: fmt.Sprintf("signer %q lacks required role %q", attr.SubjectID, requiredRole),
				})
			}
			continue
		}

		if subjectOK && attr.TrustedByNode {
			tier := entityTypeToCryptoTier(attr.EntityType)
			if cryptoTierRank(tier) > cryptoTierRank(bestTier) {
				bestTier = tier
			}
		}
	}

	rep.CryptoTier = bestTier
	rep.CryptoVerified = bestTier != "unsigned" && !hasE007(rep.Diagnostics)
	return rep
}

func extractConceptPublishers(fm map[string]any) []string {
	xodkn, ok := fm["x-odkn"].(map[string]any)
	if !ok || xodkn == nil {
		return nil
	}
	rawMeta, ok := xodkn["metadata"]
	if !ok || rawMeta == nil {
		return nil
	}
	items, ok := rawMeta.([]any)
	if !ok {
		items = []any{rawMeta}
	}
	var out []string
	seen := map[string]struct{}{}
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		pub, ok := m["publisher"].(map[string]any)
		if !ok {
			continue
		}
		key := ""
		if ref, ok := pub["ref"].(string); ok && ref != "" {
			key = ref
		} else if name, ok := pub["name"].(string); ok && name != "" {
			key = name
		}
		if key != "" {
			if _, exists := seen[key]; !exists {
				seen[key] = struct{}{}
				out = append(out, key)
			}
		}
	}
	return out
}

func matchesAuthorizedCustodian(publishers []string, subjectID string, cfg *odkn.NodeTrustConfig) bool {
	if len(publishers) == 0 || cfg == nil || len(cfg.Custodians) == 0 || subjectID == "" {
		return false
	}
	for _, pub := range publishers {
		if expected, ok := cfg.Custodians[pub]; ok && expected == subjectID {
			return true
		}
	}
	return false
}

func hasE007(diags []odkn.Finding) bool {
	for _, d := range diags {
		if d.Code == "ODKN-E007" && d.Severity == odkn.SeverityError {
			return true
		}
	}
	return false
}

func entityTypeToCryptoTier(entityType string) string {
	switch entityType {
	case "institution":
		return "institution-signed"
	case "human":
		return "human-signed"
	case "automation":
		return "automation-signed"
	default:
		return "human-signed"
	}
}

func cryptoTierRank(tier string) int {
	switch tier {
	case "institution-signed":
		return 3
	case "human-signed":
		return 2
	case "automation-signed":
		return 1
	default:
		return 0
	}
}
