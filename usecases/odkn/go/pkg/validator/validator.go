package validator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
)

// Options configures ODKN bundle validation.
type Options struct {
	SchemaPath         string
	AccessSchemaPath   string
	PolicySchemaPath   string
	ManifestSchemaPath string
	VerifyCrypto       bool
	RequireSigned      bool
	MinTrust           string
}

var (
	redistributableSPDX = map[string]struct{}{
		"CC0-1.0":      {},
		"CC-BY-4.0":    {},
		"CC-BY-SA-4.0": {},
		"ODbL-1.0":     {},
		"PDDL-1.0":     {},
		"MIT":          {},
		"Apache-2.0":   {},
	}
	recommendedSKOS = map[string]struct{}{
		"skos:broader": {}, "skos:narrower": {}, "skos:related": {},
		"skos:exactMatch": {}, "skos:closeMatch": {}, "skos:broadMatch": {},
		"skos:narrowMatch": {}, "skos:relatedMatch": {},
	}
	recommendedPROV = map[string]struct{}{
		"prov:wasDerivedFrom": {}, "prov:wasGeneratedBy": {}, "prov:used": {},
	}
	defaultTypeCategory = map[string]string{
		"concept": "generic", "reference": "generic", "policy": "generic",
		"glossary term": "generic", "taxonomy": "generic", "playbook": "generic",
		"dataset": "data", "data": "data", "table": "data",
		"bigquery table": "data", "bigquery dataset": "data",
		"data product": "data", "distribution": "data", "file": "data",
		"service": "service", "api": "service", "api endpoint": "service",
		"stream": "service", "topic": "service",
		"metric": "metric", "indicator": "metric",
		"attested computation": "computation", "pipeline": "computation",
		"transformation": "computation", "job": "computation",
	}
	dataContractPrefixes    = []string{"odcs/", "tableschema/", "jsonschema/", "avro/", "parquet/", "iceberg-rest/"}
	serviceContractPrefixes = []string{"openapi/", "asyncapi/", "graphql/", "protobuf/"}

	htmlCommentRe = regexp.MustCompile(`<!--[\s\S]*?-->`)
	emailPIIRe    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	cardDigitsRe  = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	sensitiveCol  = map[string]struct{}{
		"email": {}, "correo": {}, "telefono": {}, "phone": {},
		"ci": {}, "dni": {}, "ssn": {}, "passport": {}, "pasaporte": {},
	}
)

// ValidateBundleDir validates a bundle directory confined with os.OpenRoot.
func ValidateBundleDir(bundleRoot string, opts Options) ([]odkn.Finding, error) {
	root, err := os.OpenRoot(bundleRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return ValidateBundleFS(root.FS(), opts)
}

// ValidateBundleFS validates an OKF/ODKN bundle exposed as fs.FS.
func ValidateBundleFS(bundleFS fs.FS, opts Options) ([]odkn.Finding, error) {
	var compiled *jsonschema.Schema
	if opts.SchemaPath != "" {
		sch, err := compileSchema(opts.SchemaPath)
		if err != nil {
			return nil, fmt.Errorf("compile schema %s: %w", opts.SchemaPath, err)
		}
		compiled = sch
	}
	var accessSchema, policySchema, manifestSchema *jsonschema.Schema
	if opts.AccessSchemaPath != "" {
		sch, err := compileSchema(opts.AccessSchemaPath)
		if err != nil {
			return nil, fmt.Errorf("compile access schema %s: %w", opts.AccessSchemaPath, err)
		}
		accessSchema = sch
	}
	if opts.PolicySchemaPath != "" {
		sch, err := compileSchema(opts.PolicySchemaPath)
		if err != nil {
			return nil, fmt.Errorf("compile policy schema %s: %w", opts.PolicySchemaPath, err)
		}
		policySchema = sch
	}
	if opts.ManifestSchemaPath != "" {
		sch, err := compileSchema(opts.ManifestSchemaPath)
		if err != nil {
			return nil, fmt.Errorf("compile manifest schema %s: %w", opts.ManifestSchemaPath, err)
		}
		manifestSchema = sch
	}

	var findings []odkn.Finding
	var idxFrontmatter map[string]any
	prefixes := map[string]string{}
	typeMap := map[string]string{}
	bundleLicense := ""

	// 1. Validate root index.md if present.
	if rawIdx, err := fs.ReadFile(bundleFS, "index.md"); err == nil {
		idxDoc, err := okf.ParseDocument(rawIdx)
		if err != nil {
			findings = append(findings, odkn.Finding{
				Code:     "ODKN-E001",
				Severity: odkn.SeverityError,
				Path:     "index.md",
				Message:  err.Error(),
			})
		} else {
			idxFrontmatter = idxDoc.Frontmatter
			if lic, ok := idxDoc.Frontmatter["license"].(string); ok {
				bundleLicense = lic
			}
			if compiled != nil && idxDoc.Frontmatter["x-odkn"] != nil {
				if err := compiled.Validate(normalizeFrontmatter(idxDoc.Frontmatter)); err != nil {
					findings = append(findings, odkn.Finding{
						Code:     "ODKN-E002",
						Severity: odkn.SeverityError,
						Path:     "index.md",
						Message:  fmt.Sprintf("schema validation failed: %v", err),
					})
				}
			}
			if xodkn, ok := idxDoc.Frontmatter["x-odkn"].(map[string]any); ok {
				if pm, ok := xodkn["prefixes"].(map[string]any); ok {
					for k, v := range pm {
						if s, ok := v.(string); ok {
							prefixes[k] = s
						}
					}
				}
				if tm, ok := xodkn["type_map"].(map[string]any); ok {
					for k, v := range tm {
						if s, ok := v.(string); ok {
							typeMap[strings.ToLower(k)] = s
						}
					}
				}
			}
		}
	}

	// 2. Walk and validate all concept documents.
	concepts, err := okf.WalkConceptsFS(bundleFS)
	if err != nil {
		return nil, err
	}

	_, conceptTLPByID, tlpFindings := validateTLPAndVisibility(idxFrontmatter, concepts)
	findings = append(findings, tlpFindings...)

	for _, c := range concepts {
		findings = append(findings, validateConcept(bundleFS, c, compiled, prefixes, typeMap, bundleLicense)...)
	}

	findings = append(findings, validateAccessAndGovernanceFS(bundleFS, concepts, conceptTLPByID, accessSchema, policySchema, manifestSchema)...)

	odkn.SortFindings(findings)
	return findings, nil
}

func validateConcept(
	bundleFS fs.FS,
	c okf.ConceptEntry,
	compiled *jsonschema.Schema,
	prefixes map[string]string,
	typeMap map[string]string,
	bundleLicense string,
) []odkn.Finding {
	var findings []odkn.Finding
	fm := c.Doc.Frontmatter

	// Check IPI in raw document text (README.md §6.3).
	if reason := ScanIPI(string(c.Raw)); reason != "" {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-W006",
			Subcode:   "IPI_DETECTED",
			Severity:  odkn.SeverityWarning,
			ConceptID: c.ConceptID,
			Path:      c.RelPath,
			Message:   reason,
		})
	}

	// Check YAML 1.1 ambiguous scalars.
	for _, warn := range c.Doc.AmbiguousYAML11Keys {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-W007",
			Subcode:   "YAML_11_AMBIGUOUS_SCALAR",
			Severity:  odkn.SeverityWarning,
			ConceptID: c.ConceptID,
			Path:      c.RelPath,
			Message:   warn,
		})
	}

	rawX, hasX := fm["x-odkn"]
	if !hasX || rawX == nil {
		return findings
	}
	xodkn, ok := rawX.(map[string]any)
	if !ok {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E001",
			Severity:  odkn.SeverityError,
			ConceptID: c.ConceptID,
			Path:      c.RelPath,
			Message:   "x-odkn must be a YAML mapping",
		})
		return findings
	}

	// Legacy inline x-odkn.drift warning (ODKN-W007).
	if d, exists := xodkn["drift"]; exists && d != nil {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-W007",
			Subcode:   "LEGACY_INLINE_DRIFT",
			Severity:  odkn.SeverityWarning,
			ConceptID: c.ConceptID,
			Path:      c.RelPath,
			Message:   "inline x-odkn.drift is deprecated in v0.3; move drift state to refs/heads/odkn-drift",
		})
	}

	if compiled != nil {
		if err := compiled.Validate(normalizeFrontmatter(fm)); err != nil {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-E002",
				Severity:  odkn.SeverityError,
				ConceptID: c.ConceptID,
				Path:      c.RelPath,
				Message:   fmt.Sprintf("schema validation failed: %v", err),
			})
		}
	}

	category := resolveCategory(fm, xodkn, typeMap)
	status, _ := fm["status"].(string)
	isDeprecated := status == "deprecated"

	// Determine effective license for deprecated raw data opt-in check.
	conceptLicense := bundleLicense
	for _, entry := range asList(xodkn["metadata"]) {
		if lic, ok := entry["license"].(string); ok && lic != "" {
			conceptLicense = lic
			break
		}
	}

	// Category eligibility warnings (ODKN-W001, ODKN-W002, ODKN-W003).
	contracts := asList(xodkn["contracts"])
	if len(contracts) > 0 && (category == "generic" || category == "metric" || category == "computation") {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-W001",
			Severity:  odkn.SeverityWarning,
			ConceptID: c.ConceptID,
			Path:      c.RelPath,
			Message:   fmt.Sprintf("contracts present on category %q", category),
		})
	}
	for _, ctr := range contracts {
		std, _ := ctr["standard"].(string)
		if category == "data" && !hasAnyPrefix(std, dataContractPrefixes) {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-W003",
				Severity:  odkn.SeverityWarning,
				ConceptID: c.ConceptID,
				Path:      c.RelPath,
				Message:   fmt.Sprintf("contract standard %q incompatible with category data", std),
			})
		}
		if category == "service" && !hasAnyPrefix(std, serviceContractPrefixes) {
			findings = append(findings, odkn.Finding{
				Code:      "ODKN-W003",
				Severity:  odkn.SeverityWarning,
				ConceptID: c.ConceptID,
				Path:      c.RelPath,
				Message:   fmt.Sprintf("contract standard %q incompatible with category service", std),
			})
		}
	}

	lineage := asList(xodkn["lineage"])
	if len(lineage) > 0 && category == "generic" {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-W002",
			Severity:  odkn.SeverityWarning,
			ConceptID: c.ConceptID,
			Path:      c.RelPath,
			Message:   "lineage present on category generic",
		})
	}
	for _, lin := range lineage {
		if rel, ok := lin["relation"].(string); ok && rel != "" {
			if _, rec := recommendedPROV[rel]; !rec {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-W004",
					Severity:  odkn.SeverityWarning,
					ConceptID: c.ConceptID,
					Path:      c.RelPath,
					Message:   fmt.Sprintf("non-standard PROV relation %q", rel),
				})
			}
		}
	}

	relations := asList(xodkn["relations"])
	for _, rel := range relations {
		if pred, ok := rel["predicate"].(string); ok && pred != "" {
			if _, rec := recommendedSKOS[pred]; !rec {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-W004",
					Severity:  odkn.SeverityWarning,
					ConceptID: c.ConceptID,
					Path:      c.RelPath,
					Message:   fmt.Sprintf("non-standard SKOS predicate %q", pred),
				})
			}
		}
	}

	// Validate locator entries across metadata, contracts, lineage, relations, distributions, in_series.
	checkEntries := func(section string, entries []map[string]any, requireHashOnDual bool, deprecatedErr bool) {
		for _, entry := range entries {
			pVal, _ := entry["path"].(string)
			rVal, _ := entry["ref"].(string)
			hVal, _ := entry["sha256"].(string)

			if pVal == "" && rVal == "" {
				findings = append(findings, odkn.Finding{
					Code:      "ODKN-E002",
					Severity:  odkn.SeverityError,
					ConceptID: c.ConceptID,
					Path:      c.RelPath,
					Message:   fmt.Sprintf("%s entry missing both path and ref", section),
				})
				continue
			}

			if rVal != "" {
				if err := validateRef(rVal, prefixes); err != nil {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E004",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      c.RelPath,
						Message:   fmt.Sprintf("%s ref %q: %v", section, rVal, err),
					})
				}
			}

			if isDeprecated && rVal != "" && (pVal == "" || (requireHashOnDual && hVal == "")) {
				if deprecatedErr {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E006",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      c.RelPath,
						Message:   fmt.Sprintf("deprecated concept %s entry with ref requires local path and sha256", section),
					})
				} else if section == "relations" || section == "lineage" {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-W005",
						Severity:  odkn.SeverityWarning,
						ConceptID: c.ConceptID,
						Path:      c.RelPath,
						Message:   fmt.Sprintf("deprecated concept %s entry uses ref without local path", section),
					})
				}
			}

			if pVal != "" {
				resolved, err := resolveBundlePath(c.RelPath, pVal)
				if err != nil {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E003",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      c.RelPath,
						Message:   fmt.Sprintf("%s path %q: %v", section, pVal, err),
					})
					continue
				}
				data, err := fs.ReadFile(bundleFS, resolved)
				if err != nil {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E003",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      c.RelPath,
						Message:   fmt.Sprintf("%s path %q not readable: %v", section, pVal, err),
					})
					continue
				}

				if requireHashOnDual && rVal != "" && hVal == "" {
					findings = append(findings, odkn.Finding{
						Code:      "ODKN-E005",
						Severity:  odkn.SeverityError,
						ConceptID: c.ConceptID,
						Path:      c.RelPath,
						Message:   fmt.Sprintf("%s entry with both path and ref requires sha256", section),
					})
				}
				if hVal != "" {
					sum := sha256.Sum256(data)
					actual := hex.EncodeToString(sum[:])
					if !strings.EqualFold(actual, hVal) {
						findings = append(findings, odkn.Finding{
							Code:      "ODKN-E005",
							Severity:  odkn.SeverityError,
							ConceptID: c.ConceptID,
							Path:      resolved,
							Message:   fmt.Sprintf("sha256 mismatch for %s: expected %s, got %s", resolved, hVal, actual),
						})
					}
				}

				// Opt-in deprecated raw distribution check (<= 10 MiB, SPDX allowlist, PII/IPI).
				if isDeprecated && section == "distributions" {
					findings = append(findings, validateDeprecatedRawData(c.ConceptID, resolved, data, conceptLicense)...)
				}
			}
		}
	}

	checkEntries("metadata", asList(xodkn["metadata"]), true, true)
	checkEntries("contracts", contracts, true, true)
	checkEntries("lineage", lineage, false, false)
	checkEntries("relations", relations, false, false)
	checkEntries("distributions", asList(xodkn["distributions"]), false, false)
	checkEntries("in_series", asList(xodkn["in_series"]), false, false)

	return findings
}

func validateDeprecatedRawData(conceptID, resolved string, data []byte, license string) []odkn.Finding {
	var findings []odkn.Finding
	if _, ok := redistributableSPDX[license]; !ok {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E006",
			Subcode:   "DEPRECATED_LICENSE_NOT_REDISTRIBUTABLE",
			Severity:  odkn.SeverityError,
			ConceptID: conceptID,
			Path:      resolved,
			Message:   fmt.Sprintf("archived raw distribution requires redistributable SPDX license, got %q", license),
		})
	}
	if len(data) > 10<<20 {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E006",
			Subcode:   "DEPRECATED_RAW_TOO_LARGE",
			Severity:  odkn.SeverityError,
			ConceptID: conceptID,
			Path:      resolved,
			Message:   fmt.Sprintf("archived raw distribution exceeds 10 MiB (%d bytes)", len(data)),
		})
	}
	text := string(data)
	if reason := ScanIPI(text); reason != "" {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E006",
			Subcode:   "DEPRECATED_RAW_IPI",
			Severity:  odkn.SeverityError,
			ConceptID: conceptID,
			Path:      resolved,
			Message:   reason,
		})
	}
	if reason := ScanPII(text); reason != "" {
		findings = append(findings, odkn.Finding{
			Code:      "ODKN-E006",
			Subcode:   "DEPRECATED_RAW_PII",
			Severity:  odkn.SeverityError,
			ConceptID: conceptID,
			Path:      resolved,
			Message:   reason,
		})
	}
	return findings
}

// ScanIPI detects steganographic Unicode Tags, bidi overrides, zero-width anomalies,
// and hidden HTML comments (usecases/odkn/README.md §6.3).
func ScanIPI(text string) string {
	for _, r := range text {
		if r >= 0xE0000 && r <= 0xE007F {
			return fmt.Sprintf("IPI detected: invisible Unicode tag U+%04X", r)
		}
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return fmt.Sprintf("IPI detected: bidirectional control character U+%04X", r)
		}
		if r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF {
			return fmt.Sprintf("IPI detected: zero-width character U+%04X", r)
		}
	}
	if htmlCommentRe.MatchString(text) {
		return "IPI detected: hidden HTML comment"
	}
	return ""
}

// ScanPII checks for RFC 5322 emails, Luhn-valid payment cards, and sensitive CSV header names.
func ScanPII(text string) string {
	if emailPIIRe.MatchString(text) {
		return "PII detected: email address in archived distribution"
	}
	for _, match := range cardDigitsRe.FindAllString(text, -1) {
		digits := stripNonDigits(match)
		if len(digits) >= 13 && len(digits) <= 19 && luhnValid(digits) {
			return "PII detected: Luhn-valid card number in archived distribution"
		}
	}
	if idx := strings.IndexByte(text, '\n'); idx > 0 {
		headerLine := strings.ToLower(text[:idx])
		for _, col := range strings.Split(headerLine, ",") {
			col = strings.Trim(strings.TrimSpace(col), `"'`)
			if _, sensitive := sensitiveCol[col]; sensitive {
				return fmt.Sprintf("PII detected: sensitive column header %q", col)
			}
		}
	}
	return ""
}

func stripNonDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func compileSchema(schemaPath string) (*jsonschema.Schema, error) {
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		return nil, err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(schemaPath, doc); err != nil {
		return nil, err
	}
	return c.Compile(schemaPath)
}

// normalizeFrontmatter applies OKF §11.2 normalization before JSON Schema validation.
func normalizeFrontmatter(fm map[string]any) map[string]any {
	out := make(map[string]any, len(fm))
	for k, v := range fm {
		if v == nil || v == "" {
			continue
		}
		if s, ok := v.([]any); ok && len(s) == 0 {
			continue
		}
		out[k] = v
	}
	return out
}

func resolveCategory(fm, xodkn map[string]any, typeMap map[string]string) string {
	if cls, ok := xodkn["class"].(string); ok && cls != "" {
		return cls
	}
	if typ, ok := fm["type"].(string); ok && typ != "" {
		lower := strings.ToLower(typ)
		if mapped, ok := typeMap[lower]; ok {
			return mapped
		}
		if def, ok := defaultTypeCategory[lower]; ok {
			return def
		}
	}
	return "generic"
}

func asList(v any) []map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return []map[string]any{t}
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func validateRef(ref string, prefixes map[string]string) error {
	if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
		return nil
	}
	colon := strings.IndexByte(ref, ':')
	if colon <= 0 {
		return fmt.Errorf("must be http(s):// URI or declared CURIE")
	}
	prefix := ref[:colon]
	switch prefix {
	case "http", "https", "urn", "mailto", "file", "data", "javascript", "ftp":
		return fmt.Errorf("disallowed URI scheme %q", prefix)
	}
	if _, ok := prefixes[prefix]; !ok {
		return fmt.Errorf("undeclared CURIE prefix %q", prefix)
	}
	return nil
}

func resolveBundlePath(conceptRelPath, p string) (string, error) {
	if strings.ContainsAny(p, " \t\r\n\\") {
		return "", fmt.Errorf("invalid whitespace or backslash in path")
	}
	var joined string
	if strings.HasPrefix(p, "/") {
		joined = path.Clean(strings.TrimPrefix(p, "/"))
	} else {
		joined = path.Clean(path.Join(path.Dir(conceptRelPath), p))
	}
	if joined == "." || joined == ".." || strings.HasPrefix(joined, "../") {
		return "", fmt.Errorf("path escapes bundle root")
	}
	return joined, nil
}
