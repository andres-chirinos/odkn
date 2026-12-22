---
name: odkn-generate
description: Guide for AI agents authoring and curating self-descriptive, interlinked Open Data Knowledge Network (ODKN v0.4) bundles over OKF v0.3 across multi-format resources using Contract-First DRY linking, longitudinal Crosswalk tables, orthogonal trust/TLP 2.0 discipline, and tiered human cryptographic sign-off.
---

# Authoring ODKN v0.4 Bundles (Self-Descriptive, Multi-Format & Federated Curation)

This skill extends [`skills/okf-generate/SKILL.md`](../okf-generate/SKILL.md) with ODKN v0.4 authoring rules and pairs with [`skills/odkn-consume/SKILL.md`](../odkn-consume/SKILL.md). See [`usecases/odkn/METHODOLOGY.md`](../../usecases/odkn/METHODOLOGY.md) and [`usecases/odkn/README.md`](../../usecases/odkn/README.md) for the complete operational guide and schemas.

## 0. Core Philosophy: Multi-Format Knowledge, Self-Descriptive & Interlinked
ODKN exists to **share knowledge**—not only structured/tabular datasets, and never as an undocumented raw file dump. Plane 0 contracts (`x-odkn.contracts[]`), metadata descriptors (`x-odkn.metadata[]`), and distributions (`x-odkn.distributions[]`) can describe and reference any kind of resource: tabular CSV/Parquet (`tableschema/*`, `odcs/*`, `parquet/*`), APIs and event streams (`openapi/*`, `asyncapi/*`, `graphql/*`, `protobuf/*`), semi-structured JSON/XML (`jsonschema/*`, `avro/*`), catalog/ML descriptors (`datapackage/2.0`, `dcat/3.0`, `ckan/3.0`, `croissant/1.1`, `skos/2009`), geospatial layers, unstructured documents (PDFs), media, or external official URLs.

Every bundle must simultaneously satisfy two invariants:
1. **Self-descriptive (Zero-Infra OG-RAG):** A human or AI agent opening *only* this bundle offline must understand its domain, definitions, temporal/spatial scope (`x-odkn.coverage`), multilingual labels (`x-odkn.labels`), primary documentary provenance (`sources[]` + named `[^id]` footnotes), technical contracts, data-quality rules (`Rule`), and sanctioned computations (`Attested Computation`) without relying on undocumented external context.
2. **Interlinked across packages (Federated DataMesh):** Packages live in standalone repositories (preferring `knowledge/` as the bundle directory, with `odkn/` also acceptable; never pollute the spec/SDK repo) and federate cleanly with sibling bundles via explicit CURIE `prefixes`, longest-prefix `x-odkn.base_uri` offline resolution across sibling releases (`SHA256SUMS`), dual-pointer local snapshots (`path:` + `ref:` + `sha256:`), typed SKOS `x-odkn.relations[]`, `x-odkn.lineage[]`, and standalone `Crosswalk` tables. Non-ODKN IRIs (e.g., Wikidata, GeoNames, UNODC ICCS, ICD-10) remain `ref:`-only with citations in `sources[]`.

## 1. OKF Core Rules & Repository Invariants First
- Follow [`skills/okf-generate/SKILL.md`](../okf-generate/SKILL.md) for every core rule: cite primary sources in `sources[]` with named `[^id]` footnotes (never numbered `[^1]`), set `generated.by` to `<tool>/<model>` with RFC 3339 `generated.at` (OKF §7), set `status: draft` when awaiting domain review, and **never** write `verified[]` on agent-generated content.
- Use a leading `/` for all cross-directory local path fields (`resource`, `sources[].resource`, `x-odkn.*.path`, `rule_ref`, `superseded_by`; OKF v0.3 §6.2; never use `..`), and use relative Markdown links (`../datasets/...md`) in body prose so links resolve on GitHub.
- Include a root `.gitattributes` enforcing LF line endings (`* text=auto eol=lf`), omit YAML frontmatter from subdirectory `index.md` files (OKF `E004`) and `log.md`, and keep `log.md` ordered newest-date first (`## YYYY-MM-DD`).
- Keep bundles well below `open_bundle()`'s **50 MiB / 2,000-file** archive cap (each signed concept occupies 2 files: `.md` + `.sig.json`). Reference large binaries or multi-GB unstructured archives via verified URLs and explicit contracts rather than vendoring them directly.

## 2. Reconnaissance, Polite Ingestion & Reconciled Transforms
- Before inventing local codes or dimensions, inspect sibling DataMesh bundles (e.g., canonical territorial or statistical bundles) and reuse their canonical identifiers and classifications.
- When ingesting from public portals or document libraries, audit all surfaces (APIs, spreadsheets/CSVs, embedded charts, PDF libraries, sitemaps), respect rate limits (default to polite sequential HTTP `concurrency=1`, short delays, retries, raw snapshot caching + SHA-256 manifest when portals drop bursts), and section-index large primary-source PDFs.
- Reconcile overlapping sources algorithmically, log anomaly repairs in an auditable report, preserve raw source labels alongside canonical codes, and **never drop rows silently**—quarantine corrupted or unmapped entries explicitly via `1:0` crosswalk rows and documented `Rule` concepts.
- For tabular CSV assets, emit **UTF-8 without BOM** and **LF line endings** (preventing `ODKN-E014`), plus Parquet mirrors when useful, verifying deterministic SHA-256 checksums.

## 3. Minimal `x-odkn.type_map`, Directory Layout & Non-Duplication
- Declare `okf_version: "0.3"`, `x-odkn.base_uri`, `x-odkn.tlp_ceiling`, `x-odkn.type_map: { Classification: data, Crosswalk: data }`, and `dct:`, `dcat:`, `skos:` (plus sibling bundle) `prefixes` in root `index.md`.
- Place concepts in `datasets/`, `classifications/`, `crosswalks/`, `variables/` (or per-dataset `nodes/<dataset>/variables/`), `computations/` (`type: Attested Computation`), `rules/` (`type: Rule`), and `services/` / `metrics/` when applicable.
- **Non-duplication rules:**
  - Keep `sources[]` for documentary provenance supporting `[^id]` claims and `x-odkn.lineage[]` (`prov:used`, `prov:wasDerivedFrom`, `engine`/`job`) for operational data lineage.
  - Do not duplicate `sla.freshness` in frontmatter if a local `odcs.yaml` already defines `slaProperties`.
  - Always include computed `sha256` on local vendored `distributions[]` / `metadata[]` files (and dual-pointer `path:` + `ref:` + `sha256:` for local snapshots of external assets).

## 4. Contract-First DRY Authoring for Per-Dataset `Variable` Concepts
- Read physical column names, primitive types, and constraints automatically from Plane 0 contracts (`datapackage.yaml` with embedded `schema.fields[]`, standalone `*.schema.json`, `odcs.yaml`, `openapi.yaml`, or `jsonschema`). Never duplicate raw column-type tables in Markdown or inject proprietary keys into external standards.
- Create per-dataset `Variable` concepts (`nodes/<dataset>/variables/<field>.md`) selectively (only for fields with shared domain semantics, controlled categories, or longitudinal caveats) and shard wide datasets (e.g., 150+ column censuses) into sibling bundles to stay well below the archive cap.
- Bind each local `Variable` deterministically to its contract field via OKF `resource:` (e.g., `/nodes/<dataset>/datapackage.yaml#<resource_name>/<field_name>` or `/nodes/<dataset>/odcs.yaml#/schema/<table>/properties/<col>`) and link upward to its canonical per-level `Classification` `.md` based on real fidelity:
  - Clean official code -> `dct:conformsTo` + `skos:exactMatch` (enables `strict` joins).
  - Categorical text without code -> `skos:closeMatch` + normalization note.
  - Dirty or legacy code -> `skos:closeMatch` + local corrective `Crosswalk` & `Rule`.
- For survey variables (DDI-Lifecycle alignment), optionally include `## Question Wording`, `## Universe / Filter`, and `## Rationale / Caveats`.

## 5. Tabular `Classification`, Standalone `Crosswalk` & Longitudinal Safety
- Store code lists and longitudinal mappings in CSV/Parquet assets—never inline them in Markdown or YAML frontmatter. Use half-open `[valid_from, valid_to)` validity intervals.
- Either declare `datapackage.yaml` with embedded `schema.fields[]` directly in `x-odkn.contracts[]` (`standard: tableschema/datapackage`), or split `datapackage.yaml` into `x-odkn.metadata[]` (`standard: datapackage/2.0`) and standalone `*.schema.json` into `x-odkn.contracts[]` (`standard: tableschema/2.0` or `odcs/3.2`), always with computed `sha256` hashes.
- Author cross-wave and cross-package `Crosswalk`s as standalone concepts (`source_code`, `target_code`, `[valid_from, valid_to)`, `cardinality` in `1:1|1:N|N:1|M:N|1:0|0:1`, optional `weight` in `(0, 1]` summing to `1.0 ± 1e-6`, `rule_ref` restricted to `/rules/<id>.md` free of `..`, URLs, and IPI Unicode) linked to source and target classifications via `x-odkn.lineage[]` (`relation: prov:used`) so verified source concepts are never mutated.
- **Join safety (`strict` vs `exploratory`):** Never invent heuristic `1:N` weights on official administrative counts; restrict weighted `1:N`/`M:N` allocations strictly to additive/extensive measures backed by a documented `Rule` (never rates, medians, percentages, or categories). Preserve `1:0` and `0:1` codes explicitly (never drop in an `INNER JOIN`). Mark approximate semantic links as `skos:closeMatch` (`exploratory`).
- Author `Attested Computation` concepts (OKF §10: `runtime`, `parameters`, `executor`, `attester`, `# Computation`) strictly from sanctioned logic; in DuckDB computations, use `all_varchar=true` to preserve leading-zero codes and `[valid_from, valid_to)` temporal joins.

## 6. Plane 2 Sidecars, Orthogonal Trust & FIRST TLP 2.0 Discipline
- Populate `.odkn/access/` (`0.4`), `.odkn/policy/` (`0.3`, always `"authoritative": false` with fail-closed `client_guardrails`), and `.odkn/drift/` via `odkn profile`.
- Keep orthogonal trust signals strictly separate: `trust_tier` (frontmatter `verified[]`), `crypto_tier` / `crypto_verified` (`.odkn/attestations/*.sig.json`), `origin_verified` (`.odkn/origins/`), and `drift_status` (`.odkn/drift/`).
- Enforce FIRST TLP 2.0 (`TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`): `"TLP:RED"` is forbidden in Git (`ODKN-E011`), and any concept with effective TLP `>= TLP:GREEN` or `access_tier_hint` in `L2`/`L3` MUST set `allow_external_llm_context: false` (`ODKN-E012`). Because Git is indivisible (`ADR D16`), never rely on inline `hidden: true` or `visibility: restricted` flags as access control.

## 7. Incremental Linking, Dual Strict Validation & Tiered Human Sign-Off
- Run cross-dataset linking incrementally on `git diff` (or sibling-bundle version diff) using deterministic blocking (`in_series`, shared `dct:conformsTo`, normalized label overlap) capped at `K <= 10` candidates per concept.
- Validate every PR with zero errors/warnings (`<bundle>` = `knowledge/` or `odkn/`):
  - `python3 skills/okf-generate/scripts/validate.py --strict <bundle>`
  - `odkn validate --check-crosswalk --strict --json <bundle>` (assert stdout `== "[]"`)
  - `odkn schema-index --check <bundle>` (assert unchanged)
  - `odkn pack` + `odkn verify --min-trust discovery` (+ `SHA256SUMS` for multi-bundle offline releases)
  Never mutate `.md` `verified[]` from automated CI checks (`ADR D10`/`D14`).
- Route Tier 2 artifacts (`Classification`, `Crosswalk`, `Variable` with `skos:exactMatch`, `Rule`, `Attested Computation`, and release `snapshot.sig.json`) to human domain reviewers for dual sign-off (`verified: [{by: "human:<id>", at: ...}]` + `odkn sign <bundle> --key <key.pem> ...`).

