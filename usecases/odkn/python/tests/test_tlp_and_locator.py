"""Unit tests for FIRST TLP 2.0 visibility rules and hardened locatorRef grammar."""

from __future__ import annotations

from odkn import BundleFS, validate_bundle_fs
from odkn.schemas import load_default_validator


def _has(findings, code: str, subcode: str) -> bool:
    return any(f.code == code and f.subcode == subcode for f in findings)


def test_tlp_all_subcodes_and_hidden_warnings() -> None:
    bfs = BundleFS(mem_files={
        "index.md": b"""---
okf_version: "0.3"
title: Test
description: Test
x-odkn:
  tlp_ceiling: "TLP:CLEAR"
---
# Test
""",
        "concepts/bad.md": b"""---
type: Concept
title: Bad
description: Bad tags
tags:
  - tlp:amber
  - "TLP:WHITE"
---
# Bad
""",
        "concepts/multi.md": b"""---
type: Concept
title: Multi
description: Multi
tags:
  - "TLP:CLEAR"
  - "TLP:GREEN"
---
# Multi
""",
        "concepts/scalar_amber.md": b"""---
type: Concept
title: Scalar
description: Scalar tag without x-odkn
tags: "TLP:AMBER"
hidden: true
---
# Scalar
""",
        "concepts/public_ok.md": b"""---
type: Concept
title: Public OK
description: No false positive
visibility: public
hidden: false
---
# Public OK
""",
    })
    findings = validate_bundle_fs(bfs)
    assert _has(findings, "ODKN-E011", "TLP_TAG_INVALID")
    assert _has(findings, "ODKN-E011", "TLP_MULTIPLE_TAGS")
    assert _has(findings, "ODKN-E011", "TLP_CEILING_EXCEEDED")
    assert _has(findings, "ODKN-W013", "INLINE_HIDDEN_FLAG")
    assert not any(f.code == "ODKN-W013" and f.concept_id == "concepts/public_ok" for f in findings)


def test_tlp_red_upward_and_policy_mismatch() -> None:
    bfs = BundleFS(mem_files={
        "index.md": b"""---
okf_version: "0.3"
title: Amber Bundle
description: Amber
x-odkn:
  tlp_ceiling: "TLP:AMBER"
---
# Amber
""",
        "concepts/red.md": b"""---
type: Concept
title: Red
tags:
  - "TLP:RED"
---
# Red
""",
        "concepts/low.md": b"""---
type: Concept
title: Low
tags:
  - "TLP:CLEAR"
superseded_by: high.md
---
# Low
""",
        "concepts/high.md": b"""---
type: Concept
title: High
tags:
  - "TLP:AMBER"
---
# High
""",
        "datasets/green.md": b"""---
type: Dataset
title: Green
tags:
  - "TLP:GREEN"
---
# Green
""",
        ".odkn/policy/datasets/green.policy.json": b"""{
  "schema_version": "0.3",
  "concept_id": "datasets/green",
  "authoritative": false,
  "access_tier_hint": "L1",
  "client_guardrails": {
    "has_personal_data": false,
    "allow_external_llm_context": true
  }
}""",
    })
    findings = validate_bundle_fs(bfs)
    assert _has(findings, "ODKN-E011", "TLP_RED_IN_GIT")
    assert _has(findings, "ODKN-E011", "TLP_UPWARD_REFERENCE")
    assert _has(findings, "ODKN-E012", "POLICY_LLM_CONTEXT_VIOLATION")


def test_locator_ref_grammar_allows_https_curie_percent_encoded_and_blocks_ssrf() -> None:
    schema = load_default_validator("odkn-access-descriptor")

    def make_doc(dref: str) -> dict:
        return {
            "schema_version": "0.3",
            "concept_id": "datasets/x",
            "resources": [{
                "id": "r0",
                "access_kind": "tabular-descriptor",
                "distribution_ref": dref,
                "connector_id": "duckdb-tabular",
                "max_bytes_hint": 100,
            }],
        }

    for valid in (
        "https://datos.gob.bo/serie.parquet",
        "ine:datasets/poblacion.parquet",
        "assets/serie%202026.parquet",
        "data/file_1.csv",
    ):
        assert list(schema.iter_errors(make_doc(valid))) == [], f"should allow {valid}"

    for invalid in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data",
        "/etc/passwd",
        "../secret.parquet",
        "ftp://example.org/a.csv",
    ):
        assert list(schema.iter_errors(make_doc(invalid))) != [], f"should reject {invalid}"
