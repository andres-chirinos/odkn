package origins

import (
	"testing"
	"testing/fstest"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

func TestVerifyConceptOrigin_MatchedSubstitutionAndDrift(t *testing.T) {
	digest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	other := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	mfs := fstest.MapFS{
		".odkn/origins/datasets/a.origin.json": &fstest.MapFile{
			Data: []byte(`{
				"schema_version": "0.3",
				"concept_id": "datasets/a",
				"origins": [{
					"origin_type": "oci_referrer",
					"target_ref": "https://datos.lapaz.bo/a.parquet",
					"subject_digest": "` + digest + `",
					"verified_at": "2026-12-01T00:00:00Z",
					"provider_id": "firmadigital.bo",
					"proof": {"digest": "sha256:` + digest + `"}
				}]
			}`),
		},
	}

	cfg := &odkn.NodeTrustConfig{
		Providers: map[string]odkn.NodeProviderOverride{
			"firmadigital.bo": {Enabled: true, EntityType: "institution"},
		},
	}

	// 1. Valid matching origin proof.
	ok, findings := VerifyConceptOrigin(mfs, "datasets/a", []string{"https://datos.lapaz.bo/a.parquet"}, nil, cfg, false)
	if !ok || len(findings) != 0 {
		t.Fatalf("expected origin_verified=true, got ok=%v findings=%+v", ok, findings)
	}

	// 2. Substitution attack (proof target_ref does not match concept's declared distribution).
	ok, findings = VerifyConceptOrigin(mfs, "datasets/a", []string{"https://datos.lapaz.bo/other.parquet"}, nil, cfg, false)
	if ok || len(findings) == 0 || findings[0].Subcode != "ORIGIN_TARGET_MISMATCH" {
		t.Fatalf("expected ORIGIN_TARGET_MISMATCH, got ok=%v findings=%+v", ok, findings)
	}

	// 3. Drift digest mismatch -> degrades origin_verified=false with ORIGIN_DIGEST_DRIFTED (Error in regulated).
	dr := &odkn.DriftRecord{
		Distributions: []odkn.DistributionDrift{{
			TargetRef:    "https://datos.lapaz.bo/a.parquet",
			TargetSHA256: &other,
		}},
	}
	ok, findings = VerifyConceptOrigin(mfs, "datasets/a", []string{"https://datos.lapaz.bo/a.parquet"}, dr, cfg, true)
	if ok || len(findings) == 0 || findings[0].Subcode != "ORIGIN_DIGEST_DRIFTED" || findings[0].Severity != odkn.SeverityError {
		t.Fatalf("expected regulated ORIGIN_DIGEST_DRIFTED error, got ok=%v findings=%+v", ok, findings)
	}
}
