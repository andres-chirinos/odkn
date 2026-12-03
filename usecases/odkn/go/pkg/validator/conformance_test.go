package validator_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/attestation"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/providers"
	"github.com/open-knowledge-format/odkn/pkg/validator"
)

type conformanceSuite struct {
	SchemaVersion string            `json:"schema_version"`
	SuiteName     string            `json:"suite_name"`
	Cases         []conformanceCase `json:"cases"`
}

type conformanceCase struct {
	ID               string            `json:"id"`
	SuiteTier        string            `json:"suite_tier"`
	BundlePath       string            `json:"bundle_path"`
	EvaluationTime   string            `json:"evaluation_time"`
	MinTrust         string            `json:"min_trust"`
	VerifyCrypto     bool              `json:"verify_crypto"`
	TrustConfigPath  string            `json:"trust_config_path,omitempty"`
	ExpectedFindings []expectedFinding `json:"expected_findings"`
}

type expectedFinding struct {
	Path     string        `json:"path"`
	Code     string        `json:"code"`
	Subcode  string        `json:"subcode"`
	Severity odkn.Severity `json:"severity"`
}

func TestConformanceSuite(t *testing.T) {
	conformanceDir := filepath.Clean(filepath.Join("..", "..", "..", "conformance"))
	schemaDir := filepath.Clean(filepath.Join("..", "..", "..", "schema"))

	raw, err := os.ReadFile(filepath.Join(conformanceDir, "suite.json"))
	if err != nil {
		t.Fatalf("read suite.json: %v", err)
	}
	var suite conformanceSuite
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatalf("unmarshal suite.json: %v", err)
	}
	if len(suite.Cases) == 0 {
		t.Fatal("conformance suite has no cases")
	}

	opts := validator.Options{
		SchemaPath:         filepath.Join(schemaDir, "odkn-frontmatter.schema.json"),
		AccessSchemaPath:   filepath.Join(schemaDir, "odkn-access-descriptor.schema.json"),
		PolicySchemaPath:   filepath.Join(schemaDir, "odkn-governance-hint.schema.json"),
		ManifestSchemaPath: filepath.Join(schemaDir, "odkn-manifest.schema.json"),
	}

	for _, tc := range suite.Cases {
		t.Run(tc.SuiteTier+"/"+tc.ID, func(t *testing.T) {
			bundleDir := filepath.Join(conformanceDir, filepath.FromSlash(tc.BundlePath))
			evalTime, err := time.Parse(time.RFC3339, tc.EvaluationTime)
			if err != nil {
				t.Fatalf("parse evaluation_time %q: %v", tc.EvaluationTime, err)
			}

			caseOpts := opts
			caseOpts.MinTrust = tc.MinTrust
			caseOpts.VerifyCrypto = tc.VerifyCrypto

			findings, err := validator.ValidateBundleDir(bundleDir, caseOpts)
			if err != nil {
				t.Fatalf("ValidateBundleDir(%s): %v", bundleDir, err)
			}

			if tc.VerifyCrypto {
				var cfg *odkn.NodeTrustConfig
				if tc.TrustConfigPath != "" {
					cfgPath := filepath.Join(conformanceDir, filepath.FromSlash(tc.TrustConfigPath))
					cfg, err = providers.LoadNodeTrustConfig(cfgPath)
					if err != nil {
						t.Fatalf("LoadNodeTrustConfig(%s): %v", cfgPath, err)
					}
				}
				root, err := os.OpenRoot(bundleDir)
				if err != nil {
					t.Fatalf("OpenRoot(%s): %v", bundleDir, err)
				}
				defer root.Close()

				vres, err := attestation.VerifyBundleFS(root.FS(), attestation.VerifyOptions{
					NodeConfig: cfg,
					MinTrust:   tc.MinTrust,
					Now:        evalTime.UTC(),
				})
				if err != nil {
					t.Fatalf("VerifyBundleFS: %v", err)
				}
				findings = append(findings, vres.BundleFindings...)
				for _, rep := range vres.Reports {
					findings = append(findings, rep.Diagnostics...)
				}
				for _, rep := range vres.AccessReports {
					findings = append(findings, rep.Diagnostics...)
				}
				for _, rep := range vres.PolicyReports {
					findings = append(findings, rep.Diagnostics...)
				}
			}

			odkn.SortFindings(findings)

			if len(findings) != len(tc.ExpectedFindings) {
				t.Fatalf("finding count mismatch: got %d, want %d\ngot: %+v", len(findings), len(tc.ExpectedFindings), findings)
			}
			for i, want := range tc.ExpectedFindings {
				got := findings[i]
				if got.Path != want.Path || got.Code != want.Code || got.Subcode != want.Subcode || got.Severity != want.Severity {
					t.Errorf("finding[%d] mismatch:\n got: (%q, %q, %q, %q) msg=%q\nwant: (%q, %q, %q, %q)",
						i, got.Path, got.Code, got.Subcode, got.Severity, got.Message,
						want.Path, want.Code, want.Subcode, want.Severity)
				}
			}
		})
	}
}
