package validator

import (
	"fmt"
	"strings"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
)

// validateTLPAndVisibility validates FIRST TLP 2.0 classification on index.md (x-odkn.tlp_ceiling)
// and all concept .md documents (tags[]), including upward structured frontmatter references
// and inline hidden/visibility warnings (ODKN-E011, ODKN-W013).
func validateTLPAndVisibility(
	idxFrontmatter map[string]any,
	concepts []okf.ConceptEntry,
) (bundleCeiling string, conceptTLPByID map[string]string, findings []odkn.Finding) {
	conceptTLPByID = make(map[string]string, len(concepts))
	conceptTLPByPath := make(map[string]string, len(concepts))

	if rawCeiling, present := odkn.ExtractBundleTLPCeiling(idxFrontmatter); present {
		if rawCeiling == odkn.TLPRed {
			findings = append(findings, odkn.Finding{
				Code:     "ODKN-E011",
				Subcode:  "TLP_RED_IN_GIT",
				Severity: odkn.SeverityError,
				Path:     "index.md",
				Message:  "TLP:RED MUST NOT be published in an ODKN Git repository (x-odkn.tlp_ceiling)",
			})
		} else if canon, _, ok := odkn.ParseTLP(rawCeiling); ok {
			bundleCeiling = canon
		} else {
			findings = append(findings, odkn.Finding{
				Code:     "ODKN-E011",
				Subcode:  "TLP_TAG_INVALID",
				Severity: odkn.SeverityError,
				Path:     "index.md",
				Message:  fmt.Sprintf("invalid x-odkn.tlp_ceiling %q; expected TLP:CLEAR, TLP:GREEN, TLP:AMBER, or TLP:AMBER+STRICT", rawCeiling),
			})
		}
	}

	ceilingRank := odkn.TLPRank(bundleCeiling)

	// Pass 1: validate tags[], ceiling, TLP:RED, and inline hidden/visibility flags across all concepts
	// (including concepts without x-odkn).
	for _, c := range concepts {
		fm := c.Doc.Frontmatter
		valid, invalid := odkn.ExtractTLPTags(fm)

		for _, inv := range invalid {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E011",
				Subcode:   "TLP_TAG_INVALID",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      c.RelPath,
				Message:   fmt.Sprintf("invalid TLP tag %q; use uppercase FIRST TLP 2.0 labels", inv),
			})
		}

		hasRed := false
		highestValid := ""
		highestRank := 0
		for _, t := range valid {
			if t == odkn.TLPRed {
				hasRed = true
			}
			if r := odkn.TLPRank(t); r > highestRank {
				highestRank = r
				highestValid = t
			}
		}

		if hasRed {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E011",
				Subcode:   "TLP_RED_IN_GIT",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      c.RelPath,
				Message:   "TLP:RED MUST NOT be published in an ODKN Git repository",
			})
		}

		if len(valid) > 1 {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E011",
				Subcode:   "TLP_MULTIPLE_TAGS",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      c.RelPath,
				Message:   fmt.Sprintf("concept declares multiple TLP tags (%s); at most one is allowed", strings.Join(valid, ", ")),
			})
		}

		if ceilingRank > 0 {
			for _, t := range valid {
				if t == odkn.TLPRed {
					continue
				}
				if odkn.TLPRank(t) > ceilingRank {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E011",
						Subcode:   "TLP_CEILING_EXCEEDED",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      c.RelPath,
						Message:   fmt.Sprintf("concept tag %s exceeds bundle x-odkn.tlp_ceiling %s", t, bundleCeiling),
					})
					break
				}
			}
		}

		effective := highestValid
		if effective == "" {
			effective = bundleCeiling
		}
		if effective != "" {
			conceptTLPByID[c.ConceptID] = effective
			conceptTLPByPath[c.RelPath] = effective
		}

		// ODKN-W013: inline hidden: true or visibility != "public".
		if hiddenVal, ok := fm["hidden"].(bool); ok && hiddenVal {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-W013",
				Subcode:   "INLINE_HIDDEN_FLAG",
				Severity:  odkn.SeverityWarning,
				ConceptID: c.ConceptID,
				Path:      c.RelPath,
				Message:   "frontmatter declares hidden: true; Git is an indivisible trust boundary and inline flags do not provide access control",
			})
		}
		if visVal, ok := fm["visibility"].(string); ok {
			trimmed := strings.TrimSpace(visVal)
			if trimmed != "" && !strings.EqualFold(trimmed, "public") {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-W013",
					Subcode:   "INLINE_HIDDEN_FLAG",
					Severity:  odkn.SeverityWarning,
					ConceptID: c.ConceptID,
					Path:      c.RelPath,
					Message:   fmt.Sprintf("frontmatter declares visibility: %q; Git is an indivisible trust boundary and inline flags do not provide access control", trimmed),
				})
			}
		}
	}

	// Pass 2: check structured frontmatter local paths (x-odkn.*[].path and superseded_by)
	// for upward TLP references (lower-TLP concept referencing a higher-TLP concept in the same bundle).
	for _, c := range concepts {
		srcTLP := conceptTLPByID[c.ConceptID]
		srcRank := odkn.TLPRank(srcTLP)
		if srcRank == 0 {
			continue
		}
		for _, localPath := range collectStructuredLocalPaths(c) {
			resolved, err := resolveBundlePath(c.RelPath, localPath)
			if err != nil {
				continue
			}
			targetTLP, ok := conceptTLPByPath[resolved]
			if !ok && !strings.HasSuffix(resolved, ".md") {
				targetTLP, ok = conceptTLPByPath[resolved+".md"]
			}
			if !ok {
				continue
			}
			if odkn.TLPRank(targetTLP) > srcRank {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-E011",
					Subcode:   "TLP_UPWARD_REFERENCE",
					Severity:  odkn.SeverityError,
					ConceptID: c.ConceptID,
					Path:      c.RelPath,
					Message:   fmt.Sprintf("concept (%s) references higher-TLP local concept %s (%s)", srcTLP, resolved, targetTLP),
				})
			}
		}
	}

	return bundleCeiling, conceptTLPByID, findings
}

func collectStructuredLocalPaths(c okf.ConceptEntry) []string {
	var paths []string
	fm := c.Doc.Frontmatter
	if sup, ok := fm["superseded_by"].(string); ok && sup != "" {
		if !strings.HasPrefix(sup, "http://") && !strings.HasPrefix(sup, "https://") && !strings.Contains(sup, ":") {
			paths = append(paths, sup)
		}
	}
	xodkn, ok := fm["x-odkn"].(map[string]any)
	if !ok || xodkn == nil {
		return paths
	}
	for _, section := range []string{"metadata", "contracts", "lineage", "relations", "distributions", "in_series"} {
		for _, entry := range asList(xodkn[section]) {
			if p, ok := entry["path"].(string); ok && p != "" {
				paths = append(paths, p)
			}
		}
	}
	return paths
}
