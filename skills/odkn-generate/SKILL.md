---
name: odkn-generate
description: Guide for AI agents authoring and curating self-explaining Open Data Knowledge Network (ODKN v0.4) bundles over OKF v0.3 using Contract-First DRY linking, longitudinal Crosswalk tables, and tiered human cryptographic sign-off.
---

# Authoring ODKN v0.4 Bundles (Contract-First DRY & Longitudinal Curation)

This skill extends [`skills/okf-generate/SKILL.md`](../okf-generate/SKILL.md) with ODKN v0.4 authoring rules. See [`usecases/odkn/METHODOLOGY.md`](../../usecases/odkn/METHODOLOGY.md) for the complete operational guide and templates.

## 1. OKF Core Rules First
- Follow `skills/okf-generate/SKILL.md` for every core rule: cite primary sources in `sources[]` with `[^id]` footnotes, set `generated.by` to `<tool>/<model>` (OKF §7), and **never** write `verified[]` on agent-generated content.
- Use a leading `/` for all cross-directory local paths in `resource`, `sources[].resource`, and `x-odkn.*.path` (OKF v0.3 §6.2; never use `..`).
- Include a root `.gitattributes` enforcing LF line endings (`* text=auto eol=lf`), and omit YAML frontmatter from subdirectory `index.md` files.

## 2. Minimal `x-odkn.type_map` & Directory Layout
- Declare `x-odkn.type_map: { Classification: data, Crosswalk: data }` and `dct:`, `dcat:`, `skos:` prefixes in root `index.md`.
- Place concepts in `datasets/`, `classifications/`, `crosswalks/`, `variables/`, `computations/` (`type: Attested Computation`), and `rules/` (`type: Rule`).

## 3. Contract-First DRY Authoring for `Variable` Concepts
- Read physical column names, primitive types, and constraints automatically from Plane 0 contracts (`datapackage.yaml`, `*.schema.json`, `odcs.yaml`). Never duplicate raw column-type tables in Markdown.
- Create `Variable` concepts selectively (only for columns with domain semantics, controlled categories, or longitudinal sensitivity) to stay well below `open_bundle()`'s 50 MiB / 2,000-file archive cap.
- Bind each `Variable` deterministically to its contract column via OKF `resource:` (e.g., `/datasets/datapackage.yaml#<resource_name>/<field_name>`), link its code list via `dct:conformsTo`, and include optional `## Question Wording`, `## Universe / Filter`, and `## Rationale / Caveats` sections for survey items.

## 4. Tabular `Classification` and Standalone `Crosswalk` Assets
- Store code lists and longitudinal mappings in CSV/Parquet assets—never inline them in Markdown or YAML frontmatter.
- Put `datapackage.yaml` under `x-odkn.metadata[]` (`standard: datapackage/2.0`) and the standalone Table Schema under `x-odkn.contracts[]` (`standard: tableschema/2.0` or `odcs/3.2`) with computed `sha256` hashes.
- Author cross-wave `Crosswalk`s as standalone concepts (`source_code`, `target_code`, `[valid_from, valid_to)`, `cardinality` in `1:1|1:N|N:1|M:N|1:0|0:1`, `weight` summing to `1.0 ± 1e-6`, `rule_ref` restricted to `/rules/<id>.md`) so verified source concepts are never mutated.

## 5. Incremental Linking, Validation & Human Sign-Off
- Run cross-dataset linking incrementally on `git diff` (or sibling-bundle version diff) using deterministic blocking (`in_series`, shared `dct:conformsTo`, normalized label overlap) capped at `K <= 10` candidates per concept, and section-index large primary-source PDFs.
- Validate every PR with `python3 skills/okf-generate/scripts/validate.py --strict <bundle>` and `odkn validate <bundle> --json` (assert stdout `== "[]"`). Never mutate `.md` `verified[]` from automated CI checks (ADR D10/D14).
- Route Tier 2 artifacts (`Classification`, `Crosswalk`, `Variable` with `skos:exactMatch`, `Rule`, `Attested Computation`, and release `snapshot.sig.json`) to human domain reviewers for dual sign-off (`verified: [{by: "human:<id>", at: ...}]` + `odkn sign <bundle> --key <key.pem> ...`).
