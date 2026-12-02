package origins

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

// ConceptOriginFile is the container stored in .odkn/origins/<concept_id>.origin.json.
type ConceptOriginFile struct {
	SchemaVersion string             `json:"schema_version"`
	ConceptID     string             `json:"concept_id"`
	Origins       []odkn.OriginProof `json:"origins"`
}

// VerifyConceptOrigin verifies offline publisher origin proofs for a concept:
// (a) target_ref must match a declared distribution in frontmatter,
// (b) provider_id must be enabled in nodeCfg,
// (c) if drift.target_sha256 != null differs from subject_digest, degrades origin_verified=false
// with ODKN-W009 (ORIGIN_DIGEST_DRIFTED).
func VerifyConceptOrigin(
	bundleFS fs.FS,
	conceptID string,
	declaredRefs []string,
	drift *odkn.DriftRecord,
	nodeCfg *odkn.NodeTrustConfig,
	isRegulated bool,
) (bool, []odkn.Finding) {
	originPath := path.Join(".odkn/origins", conceptID+".origin.json")
	raw, err := fs.ReadFile(bundleFS, originPath)
	if err != nil {
		return false, nil
	}

	var file ConceptOriginFile
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Origins) == 0 {
		return false, []odkn.Finding{{
			Code: "ODKN-W009", Subcode: "ORIGIN_INVALID", Severity: odkn.SeverityWarning,
			ConceptID: conceptID, Path: originPath, Message: "malformed origin proof file",
		}}
	}

	declaredSet := make(map[string]struct{}, len(declaredRefs))
	for _, r := range declaredRefs {
		declaredSet[r] = struct{}{}
	}
	driftDigests := map[string]string{}
	if drift != nil {
		for _, d := range drift.Distributions {
			if d.TargetSHA256 != nil && *d.TargetSHA256 != "" {
				driftDigests[d.TargetRef] = *d.TargetSHA256
			}
		}
	}

	var findings []odkn.Finding
	verifiedRefs := map[string]bool{}
	for _, orig := range file.Origins {
		if _, ok := declaredSet[orig.TargetRef]; !ok {
			findings = append(findings, odkn.Finding{
				Code: "ODKN-W009", Subcode: "ORIGIN_TARGET_MISMATCH", Severity: odkn.SeverityWarning,
				ConceptID: conceptID, Path: originPath,
				Message: fmt.Sprintf("origin proof target_ref %q not declared in concept", orig.TargetRef),
			})
			continue
		}
		if nodeCfg == nil || !nodeCfg.Providers[orig.ProviderID].Enabled {
			continue
		}
		if observed, hasObserved := driftDigests[orig.TargetRef]; hasObserved {
			if !strings.EqualFold(observed, orig.SubjectDigest) {
				sev := odkn.SeverityWarning
				if isRegulated {
					sev = odkn.SeverityError
				}
				findings = append(findings, odkn.Finding{
					Code: "ODKN-W009", Subcode: "ORIGIN_DIGEST_DRIFTED", Severity: sev,
					ConceptID: conceptID, Path: originPath,
					Message: fmt.Sprintf("drift target_sha256 %s differs from origin subject_digest %s", observed, orig.SubjectDigest),
				})
				continue
			}
		}
		verifiedRefs[orig.TargetRef] = true
	}

	if len(declaredRefs) == 0 {
		return false, findings
	}
	for _, r := range declaredRefs {
		if !verifiedRefs[r] {
			return false, findings
		}
	}
	return true, findings
}
