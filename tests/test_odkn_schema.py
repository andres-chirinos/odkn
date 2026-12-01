# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Empirical Gate Pre-M1 verification for the ODKN v0.2 schema and sample bundle."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from reference_agent.bundle.document import OKFDocument

REPO = Path(__file__).resolve().parent.parent
ODKN_DIR = REPO / "usecases" / "odkn"
SCHEMA_PATH = ODKN_DIR / "schema" / "odkn-frontmatter.schema.json"
SAMPLE_BUNDLE = ODKN_DIR / "samples" / "lapaz_movilidad"
VALIDATE = REPO / "skills" / "okf-generate" / "scripts" / "validate.py"
SCAN = REPO / "skills" / "okf-consume" / "scripts" / "scan.py"

_FORBIDDEN_LOOKAROUNDS = ("(?!", "(?=", "(?<!", "(?<=")


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validator() -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(_load_schema())


def _collect_patterns(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "pattern" and isinstance(value, str):
                found.append(value)
            else:
                found.extend(_collect_patterns(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(_collect_patterns(item))
    return found


def _iter_x_odkn_locators(x_odkn: dict[str, Any]):
    for key in ("metadata", "contracts", "lineage", "relations", "distributions", "in_series"):
        val = x_odkn.get(key)
        if isinstance(val, dict):
            yield key, val
        elif isinstance(val, list):
            for entry in val:
                if isinstance(entry, dict):
                    yield key, entry


def test_schema_itself_is_valid_draft_2020_12():
    jsonschema.Draft202012Validator.check_schema(_load_schema())


def test_schema_patterns_are_re2_safe():
    patterns = _collect_patterns(_load_schema())
    assert patterns
    for pattern in patterns:
        for token in _FORBIDDEN_LOOKAROUNDS:
            assert token not in pattern, f"Non-RE2 lookaround {token!r} in pattern {pattern!r}"
        re.compile(pattern)


@pytest.mark.parametrize(
    "relpath",
    [
        "index.md",
        "datasets/rutas-puma.md",
        "datasets/rutas-puma-v0.md",
        "services/rutas-api.md",
        "concepts/transporte-urbano.md",
        "metrics/frecuencia-media.md",
    ],
)
def test_lapaz_movilidad_all_frontmatter_validates_against_schema(relpath: str):
    doc = OKFDocument.parse((SAMPLE_BUNDLE / relpath).read_text(encoding="utf-8"))
    errors = list(_validator().iter_errors(doc.frontmatter))
    assert not errors, [e.message for e in errors]


def test_schema_discriminates_bundle_vs_concept():
    validator = _validator()

    concept_with_bundle_keys = {
        "type": "Dataset",
        "x-odkn": {"prefixes": {"lapaz": "https://datos.lapaz.bo/okf/"}},
    }
    assert not validator.is_valid(concept_with_bundle_keys)

    bundle_with_concept_keys = {
        "okf_version": "0.3",
        "x-odkn": {
            "contracts": [{"standard": "odcs/3.2.0", "path": "./rutas-puma.odcs.yaml"}]
        },
    }
    assert not validator.is_valid(bundle_with_concept_keys)


@pytest.mark.parametrize(
    "bad_ref",
    [
        "urn:odkn:bo:lapaz:rutas",
        "mailto:admin@example.com",
        "file:///etc/passwd",
        "data:text/plain,hello",
        "javascript:alert(1)",
        "http:invalid",
        "lapaz:",
        "lapaz:foo bar",
        "lapaz:../secret",
    ],
)
def test_schema_rejects_disallowed_ref_schemes_and_traversal(bad_ref: str):
    doc = {
        "type": "Dataset",
        "x-odkn": {
            "metadata": [{"standard": "dcat/3.0", "ref": bad_ref}],
        },
    }
    assert not _validator().is_valid(doc)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../../../etc/passwd",
        "https://evil.com/x.yaml",
        "dir/file with space.yaml",
        "dir/file\nname.yaml",
    ],
)
def test_schema_rejects_unsafe_bundle_paths(bad_path: str):
    doc = {
        "type": "Dataset",
        "x-odkn": {
            "contracts": [{"standard": "odcs/3.2.0", "path": bad_path}],
        },
    }
    assert not _validator().is_valid(doc)


def test_schema_accepts_okf_11_2_nulls_and_custom_predicates():
    doc = {
        "type": "Concept",
        "x-odkn": {
            "class": None,
            "metadata": None,
            "contracts": None,
            "lineage": [{"relation": "prov:customOrigin", "ref": "lapaz:raw/feed"}],
            "relations": [{"predicate": "skos:customRel", "ref": "global:vocab/item"}],
        },
    }
    errors = list(_validator().iter_errors(doc))
    assert not errors, [e.message for e in errors]


def test_sample_bundle_sha256_integrity():
    checked = 0
    for md_path in sorted(SAMPLE_BUNDLE.rglob("*.md")):
        if md_path.name in ("index.md", "log.md"):
            continue
        doc = OKFDocument.parse(md_path.read_text(encoding="utf-8"))
        x_odkn = doc.frontmatter.get("x-odkn") or {}
        for _, entry in _iter_x_odkn_locators(x_odkn):
            rel = entry.get("path")
            digest = entry.get("sha256")
            if rel and digest:
                target = (
                    (SAMPLE_BUNDLE / rel.lstrip("/"))
                    if rel.startswith("/")
                    else (md_path.parent / rel)
                ).resolve()
                actual = hashlib.sha256(target.read_bytes()).hexdigest()
                assert actual == digest, f"{md_path}: {rel} sha256 mismatch"
                checked += 1
    assert checked >= 4


def test_sample_bundle_passes_okf_validate_strict_and_scan():
    val_proc = subprocess.run(
        [sys.executable, str(VALIDATE), str(SAMPLE_BUNDLE), "--strict", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert val_proc.returncode == 0, val_proc.stdout + val_proc.stderr
    val_report = json.loads(val_proc.stdout)
    assert val_report["errors"] == 0
    assert val_report["warnings"] == 0
    assert val_report["info"] == 0

    scan_proc = subprocess.run(
        [sys.executable, str(SCAN), str(SAMPLE_BUNDLE), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert scan_proc.returncode == 0, scan_proc.stdout + scan_proc.stderr
    scan_report = json.loads(scan_proc.stdout)
    assert scan_report["summary"]["concepts"] == 5
    assert scan_report["summary"]["not_concepts"] == 0
    assert scan_report["summary"]["stale"] == 0
    assert scan_report["summary"]["deprecated"] == 1
    by_id = {c["id"]: c for c in scan_report["concepts"]}
    assert by_id["datasets/rutas-puma-v0"]["replacement_id"] == "datasets/rutas-puma"
