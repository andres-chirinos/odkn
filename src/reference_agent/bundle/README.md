# Bundle

## Overview
Core OKF v0.3 bundle primitives: YAML-frontmatter Markdown parsing/serialization, trust-tier and staleness evaluation, validated concept-ID path mapping, and bottom-up `index.md` regeneration with optional Gemini directory summaries.

## Interface
- `OKFDocument`, `OKFDocumentError`, `REQUIRED_FRONTMATTER_KEYS` `[__init__.py:OKFDocument]` `[document.py:OKFDocument]` `[document.py:OKFDocumentError]` `[document.py:REQUIRED_FRONTMATTER_KEYS]` - Frontmatter + body parser, serializer, and validator.
- `normalize_verified(frontmatter)`, `trust_tier(frontmatter)`, `parse_timestamp(value)`, `is_stale(frontmatter, now=None)` `[document.py:normalize_verified]` `[document.py:trust_tier]` `[document.py:parse_timestamp]` `[document.py:is_stale]` - Verification normalization, trust-tier derivation, RFC 3339 timestamp parsing, and staleness checks.
- `concept_id_to_path(bundle_root, concept_id)`, `path_to_concept_id(bundle_root, path)`, `parse_concept_id(s)` `[__init__.py:concept_id_to_path]` `[__init__.py:path_to_concept_id]` `[paths.py:concept_id_to_path]` `[paths.py:path_to_concept_id]` `[paths.py:parse_concept_id]` - Validated concept-ID/path conversion helpers.
- `regenerate_indexes(bundle_root, *, model=..., synthesize=...) -> list[Path]` `[__init__.py:regenerate_indexes]` `[index.py:regenerate_indexes]` - Bottom-up `index.md` generator.
- `synthesize_description(rel_path, children, *, model)` `[synthesizer.py:synthesize_description]` - Single-sentence LLM directory summary generator with deterministic fallback.

## Invariants
- `REQUIRED_FRONTMATTER_KEYS` enforces presence of non-empty `"type"` in `OKFDocument.validate()` `[document.py:REQUIRED_FRONTMATTER_KEYS]` `[document.py:OKFDocument.validate]`.
- `OKFDocument.parse` strips UTF-8 BOM, requires a terminated YAML mapping block when starting with `---`, and disables PyYAML timestamp implicit resolvers (`_Loader`, `_Dumper`) while preserving unquoted timestamps in `plain_timestamps` `[document.py:OKFDocument.parse]` `[document.py:OKFDocument.serialize]`.
- `parse_timestamp` accepts RFC 3339 `YYYY-MM-DD` (UTC midnight) or offset-aware date-times; naive datetimes return `None` `[document.py:parse_timestamp]`.
- `is_stale` returns `False` for absent/null/empty `stale_after`, `True` for unparseable `stale_after`, and `now >= stale_after` otherwise `[document.py:is_stale]`.
- `trust_tier` evaluates `verified` events with `at >= generated.at` (or all valid events if `generated.at` absent), returning `"human-reviewed"`, `"machine-confirmed"`, or `"unverified"` `[document.py:trust_tier]` `[document.py:_current_events]`.
- Concept ID segments must match `^[A-Za-z0-9_][A-Za-z0-9_.\-]*$` `[paths.py:_SEGMENT_RE]` `[paths.py:_validate_segment]`.
- `regenerate_indexes` walks deepest directories first, preserves existing root `index.md` frontmatter verbatim (or initializes `okf_version: "0.3"`), and skips empty directories `[index.py:regenerate_indexes]` `[index.py:_root_frontmatter]`.

## Side Effects
- `regenerate_indexes` reads `.md` files and root `index.md` and writes `index.md` across `bundle_root` and indexed subdirectories `[index.py:regenerate_indexes]`.
- `synthesize_description` invokes `google.genai.Client().models.generate_content(...)` over network and logs warnings on failure `[synthesizer.py:synthesize_description]`.

## Verification
- Run: `pytest`
