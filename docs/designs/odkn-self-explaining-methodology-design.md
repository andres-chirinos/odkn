# OKF/ODKN Self-Explaining Data Package Methodology (v1)

*   **Author:** andreschirinos
*   **Status:** Approved
*   **Date:** 2026-12-04

--------------------------------------------------------------------------------

## Overview

This design defines a v1 operational methodology for publishing, curating, and consuming self-explaining data packages on top of the **Open Knowledge Format (OKF v0.3)** (`SPEC.md`, a Markdown + YAML frontmatter semantic graph format) and the **Open Data Knowledge Network (ODKN v0.4)** (`usecases/odkn/`, an additive profile adding `.odkn/` sidecars for access descriptors, governance hints, drift profiles, and offline cryptographic signatures). It combines three practices—**contract-first semantic linking**, **DDI/XKOS-aligned longitudinal crosswalks**, and **agent-assisted curation** with blast-radius-tiered human cryptographic sign-off—without modifying OKF core (`SPEC.md`), upstream OKF skills (`skills/okf-generate/`), or `odkn` Python schemas/CLI code in v1.

The concrete v1 deliverables are:
1. A canonical OKF `Reference` methodology guide (`usecases/odkn/METHODOLOGY.md`).
2. A dedicated ODKN authoring skill (`skills/odkn-generate/SKILL.md`, mirroring `skills/odkn-consume/SKILL.md` so upstream `skills/okf-generate/SKILL.md` remains untouched) plus a terse Section 6 addition to [`skills/odkn-consume/SKILL.md`](../../skills/odkn-consume/SKILL.md) and a cross-reference in [`usecases/odkn/README.md`](../../usecases/odkn/README.md).
3. One complete, validated pilot bundle under `usecases/odkn/samples/presupuesto_longitudinal/` demonstrating a public-budget `Dataset`, a `Classification`, a temporal `Crosswalk` with a `1:N` split, a contract-bound `Variable`, an OKF §10 `Attested Computation`, and a `Rule`, verified with zero errors and zero warnings.

## The Problem

Public-sector and statistical datasets (national budgets, administrative registries, censuses, and multi-wave household surveys) fail both human analysts and AI agents in four recurring ways:

1. **Silent longitudinal distortion:** A budget line code means *X* from 2020 to 2022 and splits into *Y* and *Z* in 2023, or a survey question changes wording, population filter, or response options between waves. When curators link concepts only with loose prose or untyped Markdown links—or when analytical engines treat non-transitive **SKOS** (*Simple Knowledge Organization System*) `skos:closeMatch` links as SQL join keys—cross-year aggregations silently double-count values or mix incompatible populations.
2. **Schema duplication and authoring friction:** Copying column types, constraints, and large classification code lists into Markdown files creates schema drift against existing machine-readable contracts (**Frictionless Data Package / Table Schema** `datapackage.yaml`, **ODCS** — *Open Data Contract Standard* `odcs.yaml`) and increases LLM context consumption. Conversely, hand-authoring raw **DDI-Lifecycle** (*Data Documentation Initiative*, statistical survey metadata) XML or **XKOS** (*Extended Knowledge Organization System*, statistical classifications) RDF imposes high maintenance overhead.
3. **Unaccountable AI curation vs. reviewer signing fatigue:** Adopting an *LLM-Wiki* pattern (a persistent Git-backed Markdown knowledge base drafted and linked by AI agents) accelerates catalog coverage, but without primary-source citations and blast-radius tiering, reviewers either approve hundreds of agent PRs without inspection (undermining `odkn sign`) or stall curation entirely.
4. **Tension between DRY live repositories and offline archival releases:** Duplicating shared national classifications (e.g., Bolivia's *División Político-Administrativa* — DPA, *Clasificación de Actividades Económicas de Bolivia* — CAEB, or national budget classifiers) inside every dataset repository creates version drift. Linking them only by external URLs breaks offline reproducibility when institutional portals go down.

**Proposed Solution:** Establish a contract-first operational methodology on top of existing OKF v0.3 and ODKN v0.4 primitives. Physical schemas remain in data contracts. Semantic concepts (`Dataset`, `Classification`, `Crosswalk`, `Variable`, `Attested Computation`, `Rule`) capture meaning, temporal correspondence tables (as CSV/Parquet + Table Schema assets), and explicit longitudinal join policies (`strict` default vs. `exploratory`). Agent-assisted curation is bounded by primary-source citations, deterministic CI checks, and tiered dual human sign-off (`verified[]` + `odkn sign`), while v1 offline releases use sibling pinned `.tar.gz` bundles and dual-pointer (`path:` + `ref:` + `sha256:`) snapshots without altering `odkn pack`.

## Goals

*   **Zero new core schemas or CLI code in v1:** Operate within OKF v0.3 (`SPEC.md`) and ODKN v0.4 (`odkn validate`, `odkn sign`, `odkn pack`, and `BundleVerifier`, the offline cryptographic verification engine) with no breaking changes to existing conformance tests.
*   **Upstream OKF isolation:** Leave `SPEC.md` and `skills/okf-generate/SKILL.md` untouched (consistent with ODKN ADR D1 and ADR D9, which keep upstream OKF files free of ODKN extensions).
*   **Contract-first DRY authoring:** Bind `Variable` concepts deterministically to physical columns in existing contracts (`datapackage.yaml` / `odcs.yaml`) via OKF's `resource:` fragment pointer instead of duplicating column types in Markdown, focusing Markdown on meaning, rationale, optional survey wording/universe, category links (`Classification`), and longitudinal bridges.
*   **Safe longitudinal joins:** Define an explicit boundary between concept-level SKOS relations (`x-odkn.relations`) and tabular temporal `Crosswalk` assets (`valid_from`, `valid_to`, `cardinality`, `weight`, `rule_ref`), enforced via Layer 0 Table Schema constraints, OKF §10 `Attested Computation` checks, and explicit consumer join policies (`strict` default vs. `exploratory` with provenance disclaimer).
*   **Accountable curation without signing fatigue or trust-washing:** Keep deterministic CI checks out of `.md` `verified[]` (preserving ADR D10 raw-byte signature immutability and ADR D14 trust-axis orthogonality), while requiring dual human sign-off (`verified[]` `human-reviewed` + `odkn sign` under local `NodeTrustConfig`) on high-impact semantic artifacts (`Classification`, `Crosswalk`, `Variable` with `skos:exactMatch`, `Rule`, `Attested Computation`, and release `snapshot.sig.json`).
*   **Offline-reproducible v1 releases:** Document a zero-code release workflow combining sibling pinned `.tar.gz` bundles (with a companion `SHA256SUMS` release-set manifest) and dual-pointer local snapshots (`path:` + `ref:` + `sha256:`), while keeping `odkn pack` offline and preserving **FIRST TLP 2.0** (*Traffic Light Protocol*, e.g., `TLP:CLEAR`, `TLP:AMBER`) repository boundaries (ADR D16).
*   **Validated pilot bundle:** Ship one public-budget sample bundle under `usecases/odkn/samples/presupuesto_longitudinal/` that passes both `skills/okf-generate/scripts/validate.py --strict` and `odkn validate` with 0 errors and 0 warnings.

## Non-Goals

*   Modifying OKF v0.3 core (`SPEC.md`), upstream `skills/okf-generate/SKILL.md`, or `usecases/odkn/schema/*.json`.
*   Adding new CLI subcommands (`odkn vendor`, `odkn check-crosswalk`), remote HTTP fetching inside `odkn pack`, or **RO-Crate** (*Research Object Crate*) `ro-crate-metadata.json` compilation in v1 (deferred to Phase 2).
*   Inlining large classification code lists or crosswalk tables inside YAML frontmatter or Markdown bodies.
*   Building an automated multi-agent orchestration daemon or custom extractors inside the `odkn` Python package.
*   Conflating OKF `trust_tier` (`unverified | machine-confirmed | human-reviewed`, derived from frontmatter `verified[]`) with ODKN `crypto_tier` (`unsigned | automation-signed | human-signed | institution-signed`, derived from `.odkn/attestations/*.sig.json`), or allowing automated linters / `odkn sign` to mutate `.md` files (ADR D10 / ADR D14).

## Open Questions

None. All six design branches were resolved during design review.

## Critical User Journeys (CUJs)

### CUJ 1: Agent-Assisted Curation of a Multi-Year Public Budget Dataset

*   **Given**: A repository with a `Dataset` concept, a machine-readable contract (`datapackage.yaml` or `odcs.yaml`) describing physical columns, and primary-source documentation (a budget classifier ministerial resolution).
*   **When**: An authoring agent (following `skills/odkn-generate/SKILL.md` and `METHODOLOGY.md`) parses the contract and drafts a `Variable` concept bound via `resource: /datasets/datapackage.yaml#presupuesto_muestra/partida_codigo` without copying physical types. The agent links categorical values to a `Classification` concept via `dct:conformsTo`, authors a standalone `Crosswalk` concept (CSV + Table Schema) recording a `1:N` budget split between 2022 and 2023 with primary-source `sources[]` and `[^id]` footnotes, and opens a Git PR. Deterministic CI runs `validate.py --strict`, `odkn validate --json`, and Table Schema checks.
*   **Then**: CI passes with 0 errors and 0 warnings without mutating `verified[]` or already-verified source concepts (preventing OKF §5.3 `verified[]` invalidation cascades, which occur when `generated.at` becomes newer than `verified[].at`). A human domain reviewer inspects the citation-anchored PR diff, records `verified: [{by: "human:<id>", at: ...}]`, and signs Tier 2 artifacts plus `snapshot.sig.json` with `odkn sign`.

### CUJ 2: Analytical Agent Performing a Longitudinal Cross-Year Query

*   **Given**: An AI agent or analyst (following `skills/odkn-consume/SKILL.md`) querying multi-year budget data (`2022` and `2024`) via local bundle files or `odkn mcp` (ODKN's offline Model Context Protocol stdio server).
*   **When**: The consumer runs in default `strict` join policy and encounters (a) an additive budget amount affected by a `1:N` split documented in a verified `Crosswalk` table and harmonized by an OKF §10 `Attested Computation`, and (b) two non-additive concepts linked only by `skos:closeMatch`.
*   **Then**: For (a), the consumer executes the sanctioned `Attested Computation` (which deterministically enforces `valid_from`/`valid_to` bounds and `SUM(weight) = 1.0` within `1e-6`). For (b), `strict` mode halts the automatic join and surfaces the exact `Variable` caveat. If the caller explicitly switches to `exploratory` mode, the consumer proceeds only by emitting a mandatory **Comparability & Taint Notice** plus a copy-pasteable `curation_task_payload` block (never mutating the read-only bundle).

### CUJ 3: Curator Publishing a Self-Contained Offline v1 Release

*   **Given**: A signed dataset bundle that references a shared national `Classification` in an external ODKN repository and an external Wikidata IRI (`https://www.wikidata.org/wiki/Q750`).
*   **When**: The curator prepares a v1 archival release using `odkn pack` offline.
*   **Then**: The curator either distributes the dataset `.tar.gz` alongside the pinned sibling classification `.tar.gz` and a companion `SHA256SUMS` release-set manifest (preserving each repository's official `custodian` signature and FIRST TLP 2.0 ceiling), or vendors a single external classification CSV locally before signing using ODKN's dual-pointer locator (`path:` + `ref:` + `sha256:`). The Wikidata IRI remains a `ref:` pointer only, and `odkn pack` produces a deterministic offline archive.

## Technical Plan (Architecture)

### 1. Four-Plane Mental Model (Aligned with `GLOSSARY.md` and ADR D15)

To avoid terminology collisions with ODKN's normative three-layer model in [`usecases/odkn/GLOSSARY.md`](../../usecases/odkn/GLOSSARY.md) (where Layer 1 = OKF `.md`, Layer 2 = `.odkn/access/`, Layer 3 = `.odkn/policy/`), this methodology organizes packaging into four orthogonal **Planes**:

```text
+-----------------------------------------------------------------------------+
| Plane 3: Offline Release Packaging (v1)                                     |
|   odkn pack -> deterministic .tar.gz + snapshot.sig.json                    |
|   External ODKN repos: sibling pinned .tar.gz + companion SHA256SUMS        |
|   External single assets: dual-pointer (path + ref + sha256) before sign    |
|   Non-ODKN IRIs (Wikidata): ref-only (never fetched)                        |
+-----------------------------------------------------------------------------+
                                      ^
+-----------------------------------------------------------------------------+
| Plane 2: ODKN v0.4 Sidecars (.odkn/)                                        |
|   Layer 2: .odkn/access/       (tabular-descriptor, data-service, caps)     |
|   Layer 3: .odkn/policy/       (non-authoritative ODRL 2.2 / TLP guardrails)|
|   State:   .odkn/drift/        (observed_profile, checks[] -> rule_ref)     |
|   Crypto:  .odkn/attestations/ (DSSE Ed25519 .sig.json, crypto_tier)        |
+-----------------------------------------------------------------------------+
                                      ^
+-----------------------------------------------------------------------------+
| Plane 1: OKF v0.3 Semantic Graph (ODKN Layer 1: *.md)                       |
|   Dataset | Classification | Crosswalk | Variable | Attested Computation    |
|   Rule  (mapped via minimal x-odkn.type_map: {Classification, Crosswalk})   |
|   (Meaning, rationale, wording/universe, SKOS/DCAT relations, sources[])    |
+-----------------------------------------------------------------------------+
                                      ^ binds columns via resource: fragment
+-----------------------------------------------------------------------------+
| Plane 0: Machine-Readable Contracts & Tabular Assets                        |
|   datapackage.yaml (Frictionless) / odcs.yaml / openapi.yaml                |
|   CSV / Parquet data files (including Classification & Crosswalk tables)    |
+-----------------------------------------------------------------------------+
```

### 2. Canonical Directory Layout & Minimal `x-odkn.type_map` Convention

In `usecases/odkn/python/src/odkn/validator.py` (`DEFAULT_TYPE_CATEGORY`), `Dataset` already resolves to `data`, `Attested Computation` resolves to `computation`, and unmapped types (`Variable`, `Rule`) resolve to `generic`. Only `Classification` and `Crosswalk` (which carry `contracts[]`, `distributions[]`, and `lineage[]`) need explicit entries in `x-odkn.type_map` to avoid `ODKN-W001` (contract on non-data/service concept) and `ODKN-W002` (lineage on generic concept). Declaring `dct:` and `dcat:` in `x-odkn.prefixes` avoids `ODKN-E004` (undeclared CURIE prefix).

Copy-paste-valid root `index.md` frontmatter:

```yaml
---
okf_version: "0.3"
title: "Presupuesto Público Longitudinal"
description: "Catálogo autoexplicativo de ejecución presupuestaria con clasificador y crosswalk temporal."
license: "CC-BY-4.0"
x-odkn:
  base_uri: https://example.org/presupuesto/
  tlp_ceiling: TLP:CLEAR
  prefixes:
    dct: http://purl.org/dc/terms/
    dcat: http://www.w3.org/ns/dcat#
    skos: http://www.w3.org/2004/02/skos/core#
  type_map:
    Classification: data
    Crosswalk: data
---
```

| Directory | OKF `type` | `x-odkn` Category | Responsibility |
| :--- | :--- | :--- | :--- |
| `datasets/` | `Dataset` | `data` (built-in) | Dataset narrative, `x-odkn.coverage`, `distributions[]`, `metadata[]`, `contracts[]`, `lineage[]`, `in_series`. |
| `classifications/` | `Classification` | `data` (`type_map`) | Controlled code lists (e.g., DPA, CAEB, budget classifier) backed by CSV/Parquet + Table Schema. |
| `crosswalks/` | `Crosswalk` | `data` (`type_map`) | Standalone longitudinal correspondence tables (`1:1`, `1:N`, `N:1`, `M:N`, `1:0`, `0:1`) backed by CSV/Parquet + Table Schema. |
| `variables/` | `Variable` | `generic` (default) | Semantic definition of a key column or survey item (rationale, optional survey wording/universe sections, `dct:conformsTo` category link, SKOS bridges). |
| `computations/` | `Attested Computation` | `computation` (built-in) | Sanctioned extraction, harmonization, or validation query conforming to OKF §10 (`runtime`, `parameters`, `executor`, `attester`, `# Computation`). |
| `rules/` | `Rule` | `generic` (default) | Legal or methodological rules referenced by `Crosswalk` rows (`rule_ref`) and `.odkn/drift/` `observed_profile.checks[].rule_ref`. |

### 3. Contract-First DRY Binding for `Variable` Concepts

To keep physical schemas in Plane 0 without losing deterministic column identity:
1. **Physical schema stays in Plane 0:** Column names, primitive types (`integer`, `string`, `date`), nullability, and regex/range constraints live only in the dataset's `datapackage.yaml` or `odcs.yaml`.
2. **Selective authoring:** Create `Variable` concepts only for fields that carry domain semantics, controlled categories, or longitudinal sensitivity—not for mechanical boilerplate columns (preserving OKF `# Schema` conciseness and respecting archive file budgets).
3. **Deterministic column pointer via OKF `resource:`:** Every `Variable` concept sets OKF's existing `resource:` field to a canonical bundle-root-relative fragment pointing into the Plane 0 contract:
   *   Frictionless Data Package: `/datasets/datapackage.yaml#<resource_name>/<field_name>` (e.g., `/datasets/datapackage.yaml#presupuesto_muestra/partida_codigo`).
   *   ODCS / OpenAPI: `/datasets/odcs.yaml#/schema/<table_name>/properties/<column_name>`.
4. **Semantic relations without warnings:** Each `Variable` concept:
   *   Lists the contract (`datapackage.yaml`) and primary-source resolution or questionnaire in `sources[]` with `[^id]` footnotes.
   *   Links to its parent `Dataset` via relative Markdown links (e.g., `../datasets/presupuesto_2022_2024.md`).
   *   Links to its controlled `Classification` via `x-odkn.relations` with predicate `dct:conformsTo` (included in ODKN's recommended predicate list, emitting zero `ODKN-W004` warnings).
   *   Links to equivalent or similar variables across waves or external vocabularies via `x-odkn.relations` (`skos:exactMatch`, `skos:closeMatch`, `skos:relatedMatch`, `skos:broadMatch`, `skos:narrowMatch`).
   *   For survey items (DDI-Lifecycle alignment), includes three optional Markdown subsections—`## Question Wording` (verbatim quote + `[^id]` citation), `## Universe / Filter`, and `## Rationale / Caveats`—inside `type: Variable` rather than introducing a separate concept type.

### 4. Tabular Contracts for `Classification` and `Crosswalk` (XKOS-Aligned)

Bulky code lists and correspondence mappings MUST live in CSV or Parquet assets referenced by `x-odkn.distributions[]` with package metadata in `x-odkn.metadata[]` (`standard: datapackage/2.0`) and field-level contracts in `x-odkn.contracts[]` (`standard: tableschema/2.0` or `odcs/3.2`)—never inlined in Markdown or YAML frontmatter. (Placing `datapackage/2.0` in `x-odkn.contracts[]` triggers `ODKN-W003`.)

*   **`Classification` Table Schema (minimum columns):**
    *   `code` (string, required): Canonical code value (e.g., `25210`).
    *   `label` (string, required): Official label.
    *   `parent_code` (string, nullable): Hierarchical parent code.
    *   `valid_from`, `valid_to` (date `YYYY-MM-DD`, half-open `[valid_from, valid_to)` where `valid_to` is null for active codes).
    *   `notes` (string, nullable): Scope notes or legal citation.
*   **`Crosswalk` Frontmatter & Table Schema (XKOS `ConceptAssociation` alignment):**
    *   **Directionality binding:** The `Crosswalk` concept frontmatter MUST identify its `source` and `target` classifications/periods via `x-odkn.lineage[]` (`prov:used` pointing to both `Classification` concepts) and state the mapping direction (`source -> target`) explicitly.
    *   **Required CSV/Parquet columns (enforced in Plane 0 Table Schema):**
        *   `source_code` (string, nullable only when `cardinality == "0:1"`): Code in source period/classification.
        *   `target_code` (string, nullable only when `cardinality == "1:0"`): Code in target period/classification.
        *   `valid_from`, `valid_to` (date `YYYY-MM-DD`, half-open `[valid_from, valid_to)`, `valid_to` nullable): Effective validity window; intervals for the same `source_code` MUST NOT overlap.
        *   `cardinality` (string enum, required): One of `1:1`, `1:N`, `N:1`, `M:N`, `1:0` (retired/discontinued), `0:1` (newly introduced).
        *   `weight` (number in `(0, 1]`, nullable): Explicit forward allocation factor for `1:N` or `M:N` splits. When present, weights for a given `(source_code, valid_from)` MUST sum to `1.0` within epsilon `1e-6` (`ABS(SUM(weight) - 1.0) <= 1e-6`).
        *   `rule_ref` (string, nullable): Bundle-root-relative OKF path to a `type: Rule` concept (e.g., `/rules/resolucion_split_25200.md`, leading `/`, no `..`, no URL schemes, passing ODKN's hidden-Unicode IPI scanner). Consumers MUST check TLP ceiling and trust rules before reading any `rule_ref` target.

Storing cross-wave mappings in standalone `Crosswalk` concepts guarantees that adding a 2024–2025 correspondence never mutates already-verified 2022 or 2023 `Dataset` / `Variable` files, preventing OKF §5.3 `verified[]` invalidation cascades.

### 5. Longitudinal Join Policy (`strict` vs. `exploratory`)

Because v1 adds no new query runtime to `odkn`, longitudinal join safety is enforced at two levels: **(a) deterministic v1 enforcement** inside Plane 0 Table Schema constraints (`cardinality` enum, `weight` bounds) and sanctioned OKF §10 `Attested Computation` queries (which assert `valid_from`/`valid_to` bounds, reject `NULL` weights on `1:N`/`M:N` rows, and verify `ABS(SUM(weight) - 1.0) <= 1e-6`), and **(b) agent-instruction enforcement** in `skills/odkn-consume/SKILL.md` for ad-hoc queries.

In the table below, **Verified** means: `trust_tier == "human-reviewed"` AND `crypto_tier in {"human-signed", "institution-signed"}` AND `crypto_verified == true` (for `production`/`regulated` profiles; in `discovery` mode, unsigned concepts are explicitly flagged as unverified).

| Bridge Mechanism | `strict` Mode (Default) | `exploratory` Mode (Explicit Opt-In) |
| :--- | :--- | :--- |
| Verified `skos:exactMatch` | **Allowed** (transitive equivalence). | **Allowed**. |
| Verified `Crosswalk` (`1:1` or `N:1` within `[valid_from, valid_to)`) | **Allowed** (deterministic remap / aggregation). | **Allowed**. |
| Verified `Crosswalk` (`1:N` or `M:N` with `weight` summing to `1.0 ± 1e-6`) **on additive/extensive measures only** | **Allowed** (weighted allocation per `rule_ref`). | **Allowed**. |
| `Crosswalk` (`1:N` / `M:N`) **on non-additive measures** (rates, medians, percentages, categorical items) or **without `weight`** | **Blocked** (halt; surface `rule_ref` and affected codes). | **Allowed with Taint** (mandatory disclaimer). |
| `Crosswalk` (`1:0` retired or `0:1` introduced) | **Explicit handling required** (preserve as unmapped/null bucket; never silent inner-join drop). | **Allowed with Taint** (mandatory disclaimer). |
| `skos:closeMatch`, `skos:relatedMatch`, untyped Markdown link (defaults to `relatedMatch`), or any unverified `Crosswalk`/link | **Blocked** (halt; surface exact `Variable` caveat). | **Allowed with Taint** (mandatory disclaimer + copy-pasteable `curation_task_payload`). |

**Read-Only `exploratory` Output Contract:** Because `odkn-consume` is read-only and never mutates bundle files, any consumer operating in `exploratory` mode MUST emit a visible **Comparability & Taint Notice** listing the non-exact or unverified bridges plus a copy-pasteable `curation_task_payload` block (`source_concept`, `target_concept`, `predicate`, `period_pair`, `suggested_action: "author_crosswalk"`) so approximate outputs cannot be mistaken for verified longitudinal series.

### 6. Agent-Assisted Curation Loop & Blast-Radius Tiered Signing

To align with OKF §7 actor grammar (`<tool>/<model>` or `<scheme>:<id>`) and [`usecases/odkn/GLOSSARY.md`](../../usecases/odkn/GLOSSARY.md) DDD roles (`custodian`, `curator`, `observer`, `bundle_maintainer`, `concept_signer`), the workflow uses three standard roles over Git PRs:

| Workflow Role | DDD / ODKN Mapping (`GLOSSARY.md`) | Actor Identifier | Responsibilities & Constraints |
| :--- | :--- | :--- | :--- |
| **Authoring Agent** | Unprivileged `curator` (PR author) | `<tool>/<model>` in `generated.by` (OKF §7) | Parses Plane 0 contracts and section-indexed primary-source PDFs; drafts `Dataset`, `Classification`, `Variable`, `Crosswalk`, and `Rule` files with `sources[]` + `[^id]` footnotes and `status: draft`. Runs cross-dataset linking incrementally on `git diff` (or sibling-bundle version diff) using deterministic blocking (`in_series`, shared `dct:conformsTo`, normalized label overlap) capped at `K <= 10` candidates per concept. Never writes `verified[]`. |
| **Deterministic CI** | `observer` (automated verifier) | CI job / `log.md` entry (never mutates `.md` `verified[]`) | Runs `python3 skills/okf-generate/scripts/validate.py --strict <bundle>`, `odkn validate <bundle> --json` (asserting 0 findings), Table Schema validation on `Classification`/`Crosswalk` CSVs, `sha256` presence checks on vendored `distributions[]`, and `scan_ipi()` on `rule_ref` values. Emits PR check annotations or `.odkn/drift/` `observed_profile.checks[]` (preserving ADR D10/D14 anti-trust-washing). |
| **Human Reviewer / Signer** | `concept_signer` / `bundle_maintainer` (`NodeTrustConfig`) | `human:<id>` in `verified[]` + Ed25519 key in `odkn sign` | Reviews citation-anchored PR diffs, writes `verified: [{by: "human:<id>", at: ...}]` (`trust_tier: human-reviewed`), and runs `odkn sign` (`crypto_tier: human-signed` or `institution-signed`). |

**Blast-Radius Tiered Dual Signing & `--min-trust` Compatibility:**

| Artifact Tier | Scope | Review & Signing Gate |
| :--- | :--- | :--- |
| **Tier 1 (Mechanical / Low Blast Radius)** | Contract-bound `Variable` concepts *without* `skos:exactMatch`, and `log.md` updates. | Deterministic CI pass. For `production` releases (where `BundleVerifier` requires signatures on every concept), `bundle_maintainer` batch-signs Tier 1 concepts at release time after CI passes. For `regulated` releases, `BundleVerifier` requires `human-reviewed` + `institution-signed` on every concept, elevating all concepts to Tier 2. |
| **Tier 2 (High-Impact Semantic Gate)** | `Classification`, `Crosswalk`, any `Variable` declaring `skos:exactMatch`, `Rule`, `Attested Computation`, and release `snapshot.sig.json`. | **Individual Dual Human Sign-Off:** Domain reviewer adds `verified: [{by: "human:<id>", at: ...}]` in frontmatter **AND** signs via `odkn sign` verified against local `NodeTrustConfig`. |

### 7. Offline v1 Release Packaging & Canonical CLI Lifecycle

`odkn pack` (`packager.py`) remains offline and deterministic. The canonical release lifecycle is:

```text
1. Authoring Agent PR
   -> 2. Deterministic CI:
         python3 skills/okf-generate/scripts/validate.py --strict <bundle>
         odkn validate <bundle> --json   # assert 0 errors & 0 warnings
   -> 3. Human Review:
         Add verified: [{by: "human:<id>", at: ...}] to Tier 2 concepts
   -> 4. Cryptographic Signing:
         odkn sign <bundle> --key <key.pem> --concept <id>   # Tier 2 (and Tier 1 batch for production)
         odkn sign <bundle> --key <key.pem> --index
         odkn sign <bundle> --key <key.pem> --snapshot
   -> 5. Post-Sign Verification & Pack:
         odkn validate <bundle> --verify --min-trust <discovery|production|regulated>
         odkn pack <bundle> -o <release.tar.gz>
```

*   **External ODKN repositories (sibling pinned `.tar.gz` bundles):** Distributed alongside the dataset release together with a companion `SHA256SUMS` (or release-set manifest listing `{tarball, sha256, base_uri, snapshot_generation}`). Each bundle preserves its own `custodian` signature, `snapshot.sig.json`, license, and FIRST TLP 2.0 ceiling (ADR D16). Offline consumers resolve expanded `ref:` CURIEs by matching the longest `x-odkn.base_uri` prefix among co-loaded sibling bundles—never fetching over the network.
*   **Single external assets (dual-pointer local snapshot):** Optionally vendored locally before step 4 in `x-odkn.distributions[]` or `x-odkn.metadata[]` using `path:` + `ref:` + `sha256:`:
    ```yaml
    x-odkn:
      distributions:
        - path: classifications/dpa_2024.csv
          ref: https://datos.bo/dpa/releases/2024/dpa_2024.csv
          sha256: "<64-hex-sha256>"
          media_type: text/csv
    ```
    Note: `ODKN-E005` verifies the `sha256` hash whenever present, but `validator.py` sets `require_hash_on_dual=False` on `distributions[]`; therefore Deterministic CI MUST reject vendored local `distributions[]` entries missing `sha256`.
*   **Non-ODKN IRIs (Wikidata, GeoNames, RDF vocabularies):** Kept as `ref:` identifiers with primary-source citations—never fetched or vendored.
*   **Phase 2 evolution:** See `## Future Improvements (Phase 2)` for opt-in `odkn vendor` and derived `ro-crate-metadata.json` export.

## Alternatives Considered

### Alternative A: Fixed Core OKF Taxonomy (`ExtractionMethod`, `SurveyQuestion`, etc. in JSON Schema)

*   **Pros**: Enforces uniform concept type names across all bundles at schema validation time without `x-odkn.type_map`.
*   **Cons**: Violates OKF v0.3 Non-Goals (`SPEC.md` §1) and ODKN ADR D7 (open localized types). Using `type: ExtractionMethod` breaks OKF §10 `Attested Computation` activation (which requires the exact case-sensitive string `"Attested Computation"`), and a separate `SurveyQuestion` type fragments `variables/` and biases the model against administrative registries.
*   **Reason for Rejection**: Violates OKF core extensibility and breaks `Attested Computation` compatibility; minimal `x-odkn.type_map` (`{ Classification: data, Crosswalk: data }`) achieves zero-warning validation (`ODKN-W001`/`W002`) with zero schema changes while keeping survey wording/universe as optional sections inside `Variable`.

### Alternative B: Encoding Temporal Crosswalks in Frontmatter `x-odkn.relations[]` and Duplicating Column Types in Markdown

*   **Pros**: Keeps all metadata and mapping rows inside a single Markdown file without separate CSV/Parquet assets.
*   **Cons**: Bloats YAML frontmatter and LLM context windows when classifications contain 500–5,000+ codes, duplicates Frictionless Table Schema / ODCS contracts (causing schema drift), and requires custom frontmatter schema extensions to validate temporal intervals and `1:N` weights.
*   **Reason for Rejection**: Violates contract-first DRY and causes excessive token consumption; storing `Classification` and `Crosswalk` tables as CSV/Parquet assets with Frictionless Table Schema contracts keeps Markdown focused on semantics, rationale, and links.

### Alternative C: Live 1-Hop Remote HTTP Freezing Inside `odkn pack` (RO-Crate Bundler in v1)

*   **Pros**: Automatically produces a single self-contained `.tar.gz` containing immediate external ODKN concepts in one command.
*   **Cons**: Turns `packager.py` (~110 lines, offline and deterministic) into a networked dependency resolver exposed to SSRF/DNS-rebinding, archive-size growth (exceeding `open_bundle()`'s 50 MiB / 2,000-file cap), TLP ceiling leakage (ADR D16), broken `snapshot.sig.json` signing order, and `ODKN-E002` (schema validation error on `odkn-manifest.schema.json`, which enforces `additionalProperties: false`). A fixed 1-hop rule also silently truncates 2-hop chains (`Dataset -> Crosswalk -> Classification`).
*   **Reason for Rejection**: Premature network complexity and trust-boundary risk in v1; sibling pinned `.tar.gz` bundles with `SHA256SUMS` plus dual-pointer (`path:` + `ref:` + `sha256:`) snapshots solve offline v1 releases with zero new code, while opt-in pre-sign `odkn vendor` and derived `ro-crate-metadata.json` remain scoped for Phase 2.

### Alternative D: Passive Warnings on `skos:closeMatch` / `skos:relatedMatch` Longitudinal Joins

*   **Pros**: Lowest friction for exploratory scripts because cross-year joins always run to completion.
*   **Cons**: Automated pipelines and LLM agents routinely ignore passive warnings, allowing non-transitive `closeMatch` links or unweighted `1:N` budget splits to silently corrupt longitudinal aggregates.
*   **Reason for Rejection**: Silent methodological distortion invalidates public-sector statistical outputs; explicit caller policies (`strict` default vs. `exploratory` with mandatory Comparability & Taint Notice) preserve exploratory analysis without hiding distortion.

### Alternative E: Uniform Human `odkn sign` on Every Concept or Automated `Auditor` Writing `verified[]`

*   **Pros**: Avoids tiering logic (uniform signing) or reduces manual clicks (automated `verified[]`).
*   **Cons**: Uniform human signing across thousands of mechanical variables causes reviewer fatigue and unreviewed approvals. Conversely, having an automated `Auditor` write `verified[]` into `.md` files elevates unreviewed LLM drafts to `machine-confirmed` (trust-washing under ADR D14) and breaks raw-byte DSSE signatures on re-audit (ADR D10).
*   **Reason for Rejection**: Keeping automated checks in CI / `.odkn/drift/` while applying blast-radius tiered signing (individual dual human sign-off on Tier 2; `bundle_maintainer` batch-signing on Tier 1 at `production` release) concentrates human scrutiny on high-impact semantic artifacts without violating ADR D10/D14.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy:**
    *   Keeping `odkn pack` offline avoids introducing SSRF and remote dependency-poisoning vectors in the packager.
    *   Sibling pinned bundles preserve ADR D16 indivisible Git/TLP boundaries; curators MUST NOT copy `TLP:AMBER` or higher assets into a `TLP:CLEAR` bundle.
    *   `Crosswalk` CSV `rule_ref` values MUST obey ODKN's bundle-root-relative path rules (`/rules/<id>.md`, no `..`, no URL schemes) and pass `scan_ipi()` in CI.
    *   Agent provenance follows OKF §5.2/§5.3 and ADR D10/D14: agents MUST NOT forge `human:<id>` entries in `verified[]`, CI MUST NOT mutate `.md` `verified[]`, and `odkn sign` never mutates `.md` files.
*   **Performance, Archive Budget & LLM Token Economics:**
    *   Storing `Classification` and `Crosswalk` code lists in CSV/Parquet assets ensures Markdown concept size scales with narrative text rather than code-list cardinality.
    *   Because `open_bundle()` (`packager.py`) enforces a hard archive cap of `50 MiB` and `2,000 files` (and each signed concept uses 2 files: `.md` + `.sig.json`), wide datasets with hundreds of columns MUST create `Variable` concepts selectively or shard into sibling bundles to stay well below 2,000 files.
    *   Cross-dataset linking runs incrementally on `git diff` (or sibling-bundle version diff) using deterministic blocking keys (`in_series`, shared `dct:conformsTo`, label overlap) capped at `K <= 10` candidates per concept, and primary-source PDF extraction MUST be section-indexed rather than ingesting full 100–400 page documents per prompt.
*   **Backward Compatibility & Rollout:**
    *   Additive on OKF v0.3 and ODKN v0.4. Zero changes to `SPEC.md`, `skills/okf-generate/SKILL.md`, `usecases/odkn/schema/`, or `usecases/odkn/python/src/odkn/`. Existing v0.3/v0.4 bundles and the baseline 51 pytest tests must remain unaffected.

--------------------------------------------------------------------------------

## Additional Resources

*   OKF v0.3 Specification: [`SPEC.md`](../../SPEC.md)
*   ODKN v0.3/v0.4 Architecture & ADRs (D1–D17): [`usecases/odkn/README.md`](../../usecases/odkn/README.md)
*   ODKN Canonical DDD Glossary: [`usecases/odkn/GLOSSARY.md`](../../usecases/odkn/GLOSSARY.md)
*   ODKN v0.4 Coverage, Profiles & Data-Service Design: [`docs/designs/odkn-v04-coverage-dataservice-profiles-design.md`](./odkn-v04-coverage-dataservice-profiles-design.md)
*   External Standards: [W3C SKOS](https://www.w3.org/TR/skos-reference/), [W3C XKOS](https://rdf-vocabulary.ddialliance.org/xkos.html), [DDI-Lifecycle / DDI-CDI](https://ddialliance.org/), [Frictionless Data Package v2](https://datapackage.org/), [Open Data Contract Standard (ODCS)](https://bitol-io.github.io/open-data-contract-standard/), [RO-Crate v1.1](https://www.researchobject.org/ro-crate/), [FIRST TLP 2.0](https://www.first.org/tlp/).

## Future Improvements (Phase 2)

*   **Opt-In Pre-Sign `odkn vendor` & Derived RO-Crate Projection:** Add an explicit pre-sign CLI command (`odkn vendor`) with HTTPS-only SSRF allowlists, fail-closed TLP ceiling validation, an isolated `.odkn/externals/` store + signed `.odkn/externals.json` provenance ledger preserving origin signatures, and a derived read-only `ro-crate-metadata.json` export compiled by `odkn pack`.
*   **Deterministic Crosswalk Linter (`odkn check-crosswalk`):** Add an optional CLI subcommand validating `Crosswalk` CSV/Parquet assets for `[valid_from, valid_to)` non-overlap, valid `cardinality` enum values, `1:N`/`M:N` weight-sum conservation (`1.0 ± 1e-6`), and existence + `scan_ipi()` compliance of referenced `rule_ref` concepts.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create/Modify

#### 1. `usecases/odkn/METHODOLOGY.md` (Create)
*   **Type / Scope**: Primary non-normative operational guide (`type: Reference`) over OKF v0.3 and ODKN v0.4.
*   **Proposed Changes**: Document:
    1. The 4-plane mental model aligned with `usecases/odkn/GLOSSARY.md` (Plane 0 Contracts/Assets, Plane 1 OKF Semantic Graph, Plane 2 ODKN `.odkn/` Sidecars, Plane 3 Offline Release Packaging).
    2. Standard folder layout and minimal `x-odkn.type_map` block (`{ Classification: data, Crosswalk: data }`) with `dct:`, `dcat:`, and `skos:` prefixes.
    3. Contract-first DRY authoring rules for `Variable` concepts. Bind columns via `resource:` fragment pointers into Plane 0 contracts, include optional DDI survey wording/universe subsections, link categories via `dct:conformsTo`, and apply selective column coverage to stay below the 2,000-file archive cap.
    4. Standard Frictionless Table Schema definitions (`x-odkn.metadata[]` `datapackage/2.0` + `x-odkn.contracts[]` `tableschema/2.0`) for `Classification` and `Crosswalk` CSV/Parquet assets (`source_code`, `target_code`, `[valid_from, valid_to)`, `cardinality` including `1:0`/`0:1`, `weight` with `1e-6` tolerance, and `rule_ref` restricted to `/rules/<id>.md`).
    5. Longitudinal join policy: `strict` default (restricting weighted `1:N`/`M:N` splits to additive measures) vs. `exploratory` (read-only Comparability & Taint Notice + `curation_task_payload`), plus deterministic v1 enforcement via Table Schema constraints and OKF §10 `Attested Computation`.
    6. Agent-assisted curation loop (Authoring Agent `<tool>/<model>`, Deterministic CI without mutating `verified[]`, Human Reviewer/Signer mapped to `GLOSSARY.md` DDD roles) and blast-radius tiered signing (`Classification`, `Crosswalk`, `skos:exactMatch` `Variable`, `Rule`, `Attested Computation`, and `snapshot` in Tier 2; `bundle_maintainer` batch-signing Tier 1 for `production` releases; all concepts elevated to Tier 2 for `regulated` releases).
    7. Offline v1 release lifecycle using exact CLI syntax (`validate.py --strict`, `odkn validate <bundle> --json`, `verified[]`, `odkn sign <bundle> --key <key.pem> --concept <id>|--index|--snapshot`, `odkn validate <bundle> --verify`, `odkn pack <bundle> -o <release.tar.gz>`), sibling pinned `.tar.gz` bundles with `SHA256SUMS` + longest-prefix `base_uri` resolution, dual-pointer (`path:` + `ref:` + `sha256:`) snapshots, and non-ODKN `ref:`-only IRIs.

#### 2. `usecases/odkn/README.md` (Modify)
*   **Type / Scope**: ODKN specification documentation.
*   **Proposed Changes**: Add a cross-reference to `./METHODOLOGY.md` alongside the existing `./GLOSSARY.md` link, and mention `samples/presupuesto_longitudinal/` alongside `samples/lapaz_movilidad/` in the subdirectories list.

#### 3. `skills/odkn-generate/SKILL.md` (Create)
*   **Type / Scope**: Dedicated ODKN v0.4 authoring skill mirroring `skills/odkn-consume/SKILL.md` (keeping upstream `skills/okf-generate/SKILL.md` untouched).
*   **Proposed Changes**: Authoring checklist linking to `usecases/odkn/METHODOLOGY.md`, instructing authoring agents to:
    *   Follow `skills/okf-generate/SKILL.md` for OKF core rules (`sources[]` + `[^id]`, `<tool>/<model>` in `generated.by`, never writing `verified[]`).
    *   Read physical column types/constraints from Plane 0 contracts (`datapackage.yaml`/`odcs.yaml`) and bind `Variable` concepts via `resource:` fragment pointers without duplicating schema tables in Markdown.
    *   Store `Classification` and `Crosswalk` tables as CSV/Parquet assets (never inlined in Markdown) and author cross-wave `Crosswalk`s as standalone concepts so verified source concepts are not mutated.
    *   Use deterministic candidate blocking (`K <= 10`) on `git diff` and restrict `rule_ref` paths to `/rules/<id>.md`.

#### 4. `skills/odkn-consume/SKILL.md` (Modify)
*   **Type / Scope**: Agent consumption skill.
*   **Proposed Changes**: Add Section 6 ("Longitudinal Joins, Crosswalks, and Offline v1 Releases") with 5–8 bullets linking to `usecases/odkn/METHODOLOGY.md`, summarizing:
    *   Default `strict` vs. explicit opt-in `exploratory` join guardrails (restricting weighted `1:N`/`M:N` splits to additive measures; blocking `closeMatch`/`relatedMatch`/untyped links and unverified crosswalks in `strict`; emitting a read-only Comparability & Taint Notice + `curation_task_payload` in `exploratory`).
    *   Offline v1 sibling `.tar.gz` resolution (`SHA256SUMS` verification + longest-prefix `x-odkn.base_uri` CURIE matching) and local-first dual-pointer (`path:` + `ref:` + `sha256:`) reading.

#### 5. `usecases/odkn/samples/presupuesto_longitudinal/` (Create)
*   **Type / Scope**: Public-budget pilot bundle targeting OKF v0.3 and ODKN v0.4 `discovery`-profile validation, kept unsigned in Git (matching `samples/lapaz_movilidad/`) with computed SHA-256 hashes. All cross-directory local `sources[].resource` and `x-odkn.*.path` entries MUST use a leading `/` (bundle-root-relative, no `..`).
*   **Files to Create**:
    *   `.gitattributes`: Enforce LF line endings (`* text=auto eol=lf`, per `usecases/odkn/README.md` §4).
    *   `index.md`: Root OKF v0.3 manifest with `okf_version: "0.3"`, `title`, `description`, `license`, `x-odkn.type_map: { Classification: data, Crosswalk: data }`, `dct:`/`dcat:`/`skos:` prefixes, `tlp_ceiling: TLP:CLEAR`.
    *   `log.md`: Append-only curation history showing authoring and CI validation entries.
    *   `datasets/index.md` (no frontmatter), `datasets/presupuesto_2022_2024.md` (`type: Dataset`, `x-odkn.coverage`, `metadata[]` -> `datapackage.yaml` with `datapackage/2.0`, `contracts[]` -> `presupuesto_muestra.schema.json` with `tableschema/2.0`, `distributions[]` -> `presupuesto_muestra.csv`), `datasets/datapackage.yaml`, `datasets/presupuesto_muestra.schema.json`, `datasets/presupuesto_muestra.csv`.
    *   `classifications/index.md` (no frontmatter), `classifications/clasificador_presupuestario.md` (`type: Classification`, `metadata[]` -> `datapackage.yaml`, `contracts[]` -> `clasificador_presupuestario.schema.json`, `distributions[]` -> `clasificador_presupuestario.csv`), `classifications/clasificador_presupuestario.csv`, `classifications/clasificador_presupuestario.schema.json`, `classifications/datapackage.yaml`.
    *   `crosswalks/index.md` (no frontmatter), `crosswalks/partidas_2022_2023.md` (`type: Crosswalk`, `lineage[]` binding source/target classifications, `metadata[]` -> `datapackage.yaml`, `contracts[]` -> `partidas_2022_2023.schema.json`, `distributions[]` -> `partidas_2022_2023.csv`), `crosswalks/partidas_2022_2023.csv` (encoding a `1:N` split `25200 -> 25210 + 25220` plus a `1:0` retired code with `[valid_from, valid_to)`, `cardinality`, `weight`, `/rules/resolucion_split_25200.md`), `crosswalks/partidas_2022_2023.schema.json`, `crosswalks/datapackage.yaml`.
    *   `variables/index.md` (no frontmatter), `variables/partida_codigo.md` (`type: Variable`, contract-first DRY with `resource: /datasets/datapackage.yaml#presupuesto_muestra/partida_codigo` and `dct:conformsTo` -> `/classifications/clasificador_presupuestario.md`).
    *   `computations/index.md` (no frontmatter), `computations/harmonizar_partidas.md` (`type: Attested Computation`, `runtime: duckdb`, typed `parameters[]`, single `# Computation` fenced SQL block asserting `valid_from`/`valid_to` bounds and `ABS(SUM(weight) - 1.0) <= 1e-6`; `executor` and `attester` intentionally omitted in the unsigned pilot bundle, emitting only `I205` info and passing `validate.py --strict`).
    *   `rules/index.md` (no frontmatter), `rules/resolucion_split_25200.md` (`type: Rule`, legal/methodological justification referenced by `Crosswalk.rule_ref`).

#### 6. `usecases/odkn/python/tests/test_conformance.py` (Modify)
*   **Type / Scope**: Automated regression & pilot bundle test.
*   **Proposed Changes**:
    *   Import `BundleVerifier` and `parse_document` from `odkn`.
    *   Add `test_presupuesto_longitudinal_sample_bundle_valid()` running `validate_bundle_dir(ODKN_ROOT / "samples" / "presupuesto_longitudinal")` asserting `findings == []` (0 errors, 0 warnings), plus `verifier = BundleVerifier(sample_dir, min_trust="discovery", allow_default_paths=False)` asserting `verifier.bundle_findings == []`, `results = verifier.verify_all()`, `all(r.ok for r in results)`, and that all 6 expected `concept_id`s are present (noting `walk_concepts()` also visits subdirectory `*/index.md` files).
    *   Add `test_methodology_okf_frontmatter()` asserting `parse_document((ODKN_ROOT / "METHODOLOGY.md").read_bytes()).frontmatter.get("type") == "Reference"`.

### Verification Plan

*   **Unit & Conformance Tests**: `cd usecases/odkn/python && PYTHONPATH=src pytest -v` (all existing tests — 51 at baseline — plus 2 new tests pass, 0 failed).
*   **Static Analysis & Linting**: `cd usecases/odkn/python && ruff check src tests` (0 errors).
*   **OKF Core Strict Validator**: `python3 skills/okf-generate/scripts/validate.py --strict usecases/odkn/samples/presupuesto_longitudinal` (0 errors, 0 warnings).
*   **ODKN Validator**: `cd usecases/odkn/python && PYTHONPATH=src python3 -c "import sys; from odkn.cli import main; sys.argv = ['odkn', 'validate', '../samples/presupuesto_longitudinal', '--json']; main()"` (assert stdout equals `[]`, confirming 0 errors, 0 warnings).
*   **Offline Packaging & Archive Load Smoke Test**:
    *   Pack: `cd usecases/odkn/python && PYTHONPATH=src python3 -c "import sys; from odkn.cli import main; sys.argv = ['odkn', 'pack', '../samples/presupuesto_longitudinal', '-o', '/tmp/presupuesto_longitudinal.tar.gz']; main()"`
    *   Load & validate archive: `cd usecases/odkn/python && PYTHONPATH=src python3 -c "from odkn import open_bundle, validate_bundle_fs; assert validate_bundle_fs(open_bundle('/tmp/presupuesto_longitudinal.tar.gz')) == []"` (0 errors, 0 warnings).

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
