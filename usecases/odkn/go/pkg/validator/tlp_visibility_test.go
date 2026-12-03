package validator_test

import (
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/validator"
)

func hasFinding(findings []odkn.Finding, code, subcode string) bool {
	for _, f := range findings {
		if f.Code == code && f.Subcode == subcode {
			return true
		}
	}
	return false
}

func TestTLPVisibilityRules(t *testing.T) {
	schemaPath := filepath.Clean(filepath.Join("..", "..", "..", "schema", "odkn-frontmatter.schema.json"))

	t.Run("TLP_TAG_INVALID and TLP_MULTIPLE_TAGS and scalar tag without x-odkn", func(t *testing.T) {
		bfs := fstest.MapFS{
			"index.md": {Data: []byte(`---
okf_version: "0.3"
title: Test
description: Test
x-odkn:
  tlp_ceiling: "TLP:CLEAR"
---
# Test
`)},
			"concepts/bad_tag.md": {Data: []byte(`---
type: Concept
title: Bad Tag
description: Lowercase and obsolete TLP tags
tags:
  - tlp:amber
  - "TLP:WHITE"
---
# Bad Tag
`)},
			"concepts/multi.md": {Data: []byte(`---
type: Concept
title: Multi TLP
description: Two TLP tags
tags:
  - "TLP:CLEAR"
  - "TLP:GREEN"
---
# Multi TLP
`)},
			"concepts/scalar_exceed.md": {Data: []byte(`---
type: Concept
title: Scalar Tag No XODKN
description: Scalar tag exceeding ceiling without x-odkn
tags: "TLP:AMBER"
---
# Scalar
`)},
		}

		findings, err := validator.ValidateBundleFS(bfs, validator.Options{SchemaPath: schemaPath})
		if err != nil {
			t.Fatalf("ValidateBundleFS: %v", err)
		}
		if !hasFinding(findings, "ODKN-E011", "TLP_TAG_INVALID") {
			t.Errorf("expected TLP_TAG_INVALID, got %+v", findings)
		}
		if !hasFinding(findings, "ODKN-E011", "TLP_MULTIPLE_TAGS") {
			t.Errorf("expected TLP_MULTIPLE_TAGS, got %+v", findings)
		}
		if !hasFinding(findings, "ODKN-E011", "TLP_CEILING_EXCEEDED") {
			t.Errorf("expected TLP_CEILING_EXCEEDED for scalar tag without x-odkn, got %+v", findings)
		}
	})

	t.Run("TLP_RED_IN_GIT on index and concept", func(t *testing.T) {
		bfs := fstest.MapFS{
			"index.md": {Data: []byte(`---
okf_version: "0.3"
title: Red Bundle
description: Invalid RED ceiling
x-odkn:
  tlp_ceiling: "TLP:RED"
---
# Red
`)},
			"concepts/secret.md": {Data: []byte(`---
type: Concept
title: Secret
description: Red tag in git
tags:
  - "TLP:RED"
---
# Secret
`)},
		}
		findings, err := validator.ValidateBundleFS(bfs, validator.Options{})
		if err != nil {
			t.Fatalf("ValidateBundleFS: %v", err)
		}
		redCount := 0
		for _, f := range findings {
			if f.Code == "ODKN-E011" && f.Subcode == "TLP_RED_IN_GIT" {
				redCount++
			}
		}
		if redCount != 2 {
			t.Errorf("expected 2 TLP_RED_IN_GIT findings (index + concept), got %d: %+v", redCount, findings)
		}
	})

	t.Run("TLP_UPWARD_REFERENCE via relation path and superseded_by", func(t *testing.T) {
		bfs := fstest.MapFS{
			"index.md": {Data: []byte(`---
okf_version: "0.3"
title: Upward Ref
description: Upward ref test
x-odkn:
  tlp_ceiling: "TLP:AMBER"
---
# Upward
`)},
			"concepts/public.md": {Data: []byte(`---
type: Concept
title: Public
description: Lower TLP referencing higher TLP
tags:
  - "TLP:CLEAR"
superseded_by: internal.md
x-odkn:
  relations:
    - predicate: skos:related
      path: internal.md
---
# Public
`)},
			"concepts/internal.md": {Data: []byte(`---
type: Concept
title: Internal
description: Restricted concept
tags:
  - "TLP:AMBER"
---
# Internal
`)},
		}
		findings, err := validator.ValidateBundleFS(bfs, validator.Options{})
		if err != nil {
			t.Fatalf("ValidateBundleFS: %v", err)
		}
		upwardCount := 0
		for _, f := range findings {
			if f.Code == "ODKN-E011" && f.Subcode == "TLP_UPWARD_REFERENCE" {
				upwardCount++
			}
		}
		if upwardCount != 2 {
			t.Errorf("expected 2 TLP_UPWARD_REFERENCE findings (superseded_by + relation path), got %d: %+v", upwardCount, findings)
		}
	})

	t.Run("ODKN-E012 POLICY_LLM_CONTEXT_VIOLATION and POLICY_TIER_TLP_MISMATCH", func(t *testing.T) {
		bfs := fstest.MapFS{
			"index.md": {Data: []byte(`---
okf_version: "0.3"
title: Policy TLP
description: Policy consistency test
x-odkn:
  tlp_ceiling: "TLP:AMBER"
---
# Policy TLP
`)},
			"datasets/green.md": {Data: []byte(`---
type: Dataset
title: Green
description: TLP:GREEN must disallow external LLM context
tags:
  - "TLP:GREEN"
---
# Green
`)},
			".odkn/policy/datasets/green.policy.json": {Data: []byte(`{
  "schema_version": "0.3",
  "concept_id": "datasets/green",
  "authoritative": false,
  "access_tier_hint": "L1",
  "client_guardrails": {
    "has_personal_data": false,
    "allow_external_llm_context": true
  }
}`)},
			"datasets/inherited_amber.md": {Data: []byte(`---
type: Dataset
title: Inherited Amber
description: No concept TLP tag -> inherits TLP:AMBER from index.md
---
# Inherited
`)},
			".odkn/policy/datasets/inherited_amber.policy.json": {Data: []byte(`{
  "schema_version": "0.3",
  "concept_id": "datasets/inherited_amber",
  "authoritative": false,
  "access_tier_hint": "L0",
  "client_guardrails": {
    "has_personal_data": false,
    "allow_external_llm_context": false
  }
}`)},
			"datasets/clear_l2.md": {Data: []byte(`---
type: Dataset
title: Clear L2
description: TLP:CLEAR contradicts L2
tags:
  - "TLP:CLEAR"
---
# Clear L2
`)},
			".odkn/policy/datasets/clear_l2.policy.json": {Data: []byte(`{
  "schema_version": "0.3",
  "concept_id": "datasets/clear_l2",
  "authoritative": false,
  "access_tier_hint": "L2",
  "client_guardrails": {
    "has_personal_data": false,
    "allow_external_llm_context": false
  }
}`)},
		}
		findings, err := validator.ValidateBundleFS(bfs, validator.Options{})
		if err != nil {
			t.Fatalf("ValidateBundleFS: %v", err)
		}
		if !hasFinding(findings, "ODKN-E012", "POLICY_LLM_CONTEXT_VIOLATION") {
			t.Errorf("expected POLICY_LLM_CONTEXT_VIOLATION for TLP:GREEN, got %+v", findings)
		}
		mismatchCount := 0
		for _, f := range findings {
			if f.Code == "ODKN-E012" && f.Subcode == "POLICY_TIER_TLP_MISMATCH" {
				mismatchCount++
			}
		}
		if mismatchCount != 2 {
			t.Errorf("expected 2 POLICY_TIER_TLP_MISMATCH findings (inherited AMBER+L0 and CLEAR+L2), got %d: %+v", mismatchCount, findings)
		}
	})

	t.Run("ODKN-W013 INLINE_HIDDEN_FLAG without false positive on visibility public", func(t *testing.T) {
		bfs := fstest.MapFS{
			"index.md": {Data: []byte(`---
okf_version: "0.3"
title: Hidden Test
description: Hidden flags test
---
# Hidden
`)},
			"concepts/ok.md": {Data: []byte(`---
type: Concept
title: Public OK
description: No warning for visibility public or hidden false
hidden: false
visibility: public
---
# OK
`)},
			"concepts/hidden_true.md": {Data: []byte(`---
type: Concept
title: Hidden True
description: Should warn
hidden: true
---
# Hidden True
`)},
			"concepts/vis_restricted.md": {Data: []byte(`---
type: Concept
title: Restricted Vis
description: Should warn
visibility: restricted
---
# Restricted Vis
`)},
		}
		findings, err := validator.ValidateBundleFS(bfs, validator.Options{})
		if err != nil {
			t.Fatalf("ValidateBundleFS: %v", err)
		}
		warnCount := 0
		for _, f := range findings {
			if f.Code == "ODKN-W013" && f.Subcode == "INLINE_HIDDEN_FLAG" {
				if f.ConceptID == "concepts/ok" {
					t.Errorf("unexpected false positive ODKN-W013 on concepts/ok: %+v", f)
				}
				warnCount++
			}
		}
		if warnCount != 2 {
			t.Errorf("expected 2 ODKN-W013 warnings, got %d: %+v", warnCount, findings)
		}
	})
}
