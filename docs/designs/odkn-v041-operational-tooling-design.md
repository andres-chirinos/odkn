# ODKN v0.4.1 Offline Operational Tooling

*   **Author:** andreschirinos
*   **Status:** Approved
*   **Date:** 2026-12-05

--------------------------------------------------------------------------------

## Overview

This design specifies **v0.4.1 Offline Operational Tooling** for the **Open Data Knowledge Network (ODKN)** reference Python package (`usecases/odkn/python/src/odkn/`). An ODKN **bundle** is a directory or archive structured under the **Open Knowledge Format (OKF)** specification: it contains **concepts** (Markdown files with YAML frontmatter declaring a `type` such as `Dataset`, `Classification`, `Crosswalk`, or `Variable`), optional cryptographic signatures (`.sig.json` attestations), local data contracts, and navigation files (`index.md`, `log.md`).

This release introduces zero new required third-party dependencies in `pyproject.toml` and zero changes to `SPEC.md` or `usecases/odkn/schema/*.json`. It implements the v0.4.1 offline tooling for [`usecases/odkn/METHODOLOGY.md`](../../usecases/odkn/METHODOLOGY.md) through two pluggable protocols mirroring `VerificationProvider` ([`providers.py`](../../usecases/odkn/python/src/odkn/providers.py)):

1. **OKF §3.1/§8/§9/§11.2 Navigation Compliance & Indirect Prompt Injection (IPI) Coverage:** Align `okf.py:walk_concepts()` with OKF §3.1/§8/§11.2 by excluding all `**/index.md` and `**/log.md` navigation files by default (with an explicit opt-in legacy flag for older multi-node catalogs), and add a dedicated `scan_ipi()` pass over all `**/index.md` and `**/log.md` files in `validate_bundle_fs()`.
2. **Standard-Agnostic Schema Extraction & Agent-Readable Markdown (`ContractSchemaAdapter`):** Expose a pluggable `ContractSchemaAdapter` protocol with three built-in adapters (**Frictionless Data Package v2 / Table Schema**, **ODCS v2/v3**, and **OpenAPI 3.x**) producing a normalized `ContractField` intermediate representation (IR). A single sanitized renderer powers both disk authoring (`odkn schema-index`) and a read-only Model Context Protocol (MCP) tool (`get_schema_markdown(concept_id)`) that synthesizes dataset schema tables on demand.
3. **Deterministic Strict Validation & Crosswalk Checking:** Add `src/odkn/__main__.py` (`python3 -m odkn`), `odkn validate --strict` and `--check-crosswalk`, plus a thin `odkn check-crosswalk` alias (`ODKN-E013` / `ODKN-W015`). Validate `Crosswalk` CSV temporal intervals, sweep-line `Decimal` weight sums, `rule_ref` safety, and `Variable` contract bindings.
4. **Pluggable Local Offline Profiler (`DistributionProfiler` + `odkn profile`):** Expose a pluggable `DistributionProfiler` protocol with a built-in streaming CSV profiler emitting schema-validated, structural-only `.odkn/drift/<concept_id>.json` and `.odkn/drift/_run.json` files atomically without mutating Markdown files.

## The Problem

Implementing [`usecases/odkn/METHODOLOGY.md`](../../usecases/odkn/METHODOLOGY.md) on real catalogs (`samples/presupuesto_longitudinal` and federated multi-node catalogs) exposed four operational gaps in `odkn` v0.4:

1. **Subdirectory `index.md` / `log.md` misclassification and IPI blind spot:** `okf.py:walk_concepts()` only excludes root `index.md`, `log.md`, and `README.md`. Subdirectory `index.md` files (such as `variables/index.md`) leak into `BundleVerifier.verify_all()` as concepts, while `index.md` and `log.md` files are never scanned by `scan_ipi()` even though OKF §8/§9 promotes them as primary entrypoints for AI agents.
2. **Raw JSON/YAML contract friction for AI agents:** Machine-readable contracts (`datapackage.yaml`, `*.schema.json`, `odcs.yaml`, `openapi.yaml`) are verbose for LLM context windows and do not map physical columns to OKF `Variable` concepts or shared **SKOS** (Simple Knowledge Organization System) / **DCAT** (Data Catalog Vocabulary) classifications. Agents need a concise, standard-agnostic Markdown table (`Resource | Column | Type | Local Variable | Relation`) materialized in `variables/index.md` or synthesized on demand via MCP.
3. **Unchecked longitudinal `Crosswalk` invariants and `Variable` column bindings:** `odkn validate` has no `--strict` flag (exiting `0` on warnings), no `python3 -m odkn` entrypoint, and does not verify `Crosswalk` CSV intervals/weights, `rule_ref` safety, or whether a `Variable` concept's `resource:` pointer resolves to a column in its declared contract.
4. **No built-in generator for `.odkn/drift/` observed profiles:** `verifier.py` and `mcp_server.py` already validate and serve `.odkn/drift/<concept_id>.json` (`observed_profile` + `checks[]`) and `_run.json`, but `odkn` ships no offline CLI command to profile local CSV distributions and emit schema-valid drift files.

## Goals

*   **Zero new required dependencies:** Use only Python 3.11+ stdlib (`csv`, `decimal`, `hashlib`, `json`, `os`, `tempfile`, `urllib.parse`) plus existing `pyyaml`, `jsonschema`, `cryptography`, and `click`.
*   **OKF §3.1/§8/§9/§11.2 navigation compliance:** Exclude all `**/index.md`, `**/log.md`, and frontmatter-less `.md` files from `walk_concepts()` by default (OKF §3.1/§11.2 forbid treating `index.md`/`log.md` as concepts regardless of frontmatter), scan all `**/index.md` and `**/log.md` files with `scan_ipi()`, and synthesize missing `variables/index.md` schema views on demand in MCP (`ADR D14` unsigned derived views; `ADR D16` anti-oracle gating).
*   **Standard-agnostic schema extraction & safe Markdown output:** Ship `ContractSchemaAdapter` protocol + registry with 3 built-in adapters (`frictionless`, `odcs`, `openapi`) powering `odkn schema-index` (`--check`, `--stdout`, plain `## Schema Index` headings, zero HTML comments, atomic writes) and MCP `get_schema_markdown(concept_id)` with full Traffic Light Protocol (TLP) high-water-mark headers and verified contract reads.
*   **Deterministic Crosswalk & Variable validation:** Ship `src/odkn/__main__.py`, orthogonal `odkn validate --strict` and `--check-crosswalk`, plus thin alias `odkn check-crosswalk` (`ODKN-E013` / `ODKN-W015`), enforcing temporal non-overlap, $O(N \log N)$ sweep-line `Decimal` weight conservation (`1.0 ± 1e-6`), and zero raw CSV cell echo in diagnostics.
*   **Structural-only streaming `odkn profile`:** Ship `DistributionProfiler` protocol + built-in stdlib CSV streaming profiler writing schema-validated `.odkn/drift/<concept_id>.json` (`<= 16 KiB` `observed_profile`) and `_run.json` (with clean-git `HEAD` or deterministic 64-hex SHA-256 tree-hash fallback) atomically.
*   **Backward compatibility:** All 53 baseline tests in `usecases/odkn/python/tests/` continue to pass without regression.

## Non-Goals

*   Adding `pyarrow`, `duckdb`, or any new third-party dependency to `usecases/odkn/python/pyproject.toml` (`ADR D9`: minimal offline SDK dependency boundary).
*   Networked HTTP probing, remote `$ref` resolution, or heuristic `observed_bbox` / `gap_intervals` inference inside `odkn profile`.
*   Mutating root `index.md` or any signed concept `.md` file from `odkn schema-index` or `odkn profile` (`ADR D10`: drift and derived outputs live outside signed concept files).
*   Using HTML comment markers (`<!-- ... -->`) in generated Markdown (blocked by `validator.py:HTML_COMMENT_RE`, which flags all HTML comments as `ODKN-W006` IPI findings).
*   Modifying `SPEC.md`, `usecases/odkn/schema/*.json`, or `odkn pack` (bundle archiver); `odkn vendor` (external concept freezing) and derived **RO-Crate** (`ro-crate-metadata.json`, Research Object Crate) export remain Phase 2.

## Open Questions

None. All architectural branches were resolved during design review.

## Critical User Journeys (CUJs)

### CUJ 1: CI Gate Validating Crosswalks, Variable Bindings, and Navigation IPI

*   **Given:** A bundle containing `Crosswalk` CSV tables, `Variable` concepts bound via `resource: <contract>#<fragment>`, and subdirectory `index.md` navigation files.
*   **When:** CI runs `python3 -m odkn validate <bundle> --strict --check-crosswalk` (or `odkn check-crosswalk <bundle> --strict --json`).
*   **Then:** `walk_concepts()` excludes all `**/index.md` and `**/log.md` navigation files from concept verification while `validate_bundle_fs()` runs `scan_ipi()` on every `**/index.md` and `**/log.md` file. Crosswalk CSVs are validated for cardinality, temporal non-overlap, $O(N \log N)$ sweep-line `Decimal` weight sums (`1.0 ± 1e-6`), and `rule_ref` safety; `Variable` `resource:` fragments are verified via the matching `ContractSchemaAdapter`; and any error or warning causes exit code `1`.

### CUJ 2: Agent Reading Standard-Agnostic Markdown Schema Index (Disk or MCP)

*   **Given:** A `Dataset` concept referencing a local Frictionless `datapackage.yaml`, `odcs.yaml`, or `openapi.yaml` contract, plus local `Variable` concepts linking columns to shared classifications via **Dublin Core Terms (`dct:`)** (`dct:conformsTo`) or SKOS (`skos:exactMatch`, `skos:closeMatch`).
*   **When:** A curator runs `odkn schema-index <bundle>` (or CI runs `odkn schema-index <bundle> --check`), OR an AI agent calls MCP `get_schema_markdown(concept_id)` on a bundle with or without a committed `variables/index.md`.
*   **Then:** The shared renderer extracts normalized `ContractField` rows via the matching `ContractSchemaAdapter`, sanitizes all strings against IPI and Markdown injection, and emits a sanitized Markdown table (`Resource | Column | Type | Local Variable | Relation`) under `## Schema Index` (replacing only the table block while preserving surrounding human prose and subsections, without adding frontmatter or HTML comments). In MCP, `get_schema_markdown` enforces `BundleVerifier` trust/TLP/anti-oracle checks, returns TLP high-water-mark metadata, and marks the view as an unsigned derived view.

### CUJ 3: Curator Profiling Local CSV Distributions into `.odkn/drift/`

*   **Given:** A local bundle directory (git or non-git) with `Dataset`, `Classification`, or `Crosswalk` concepts pointing to local CSV distributions.
*   **When:** The curator or CI runs `odkn profile <bundle> --now 2026-12-04T12:00:00Z`.
*   **Then:** The built-in streaming CSV `DistributionProfiler` computes `row_count`, `byte_size`, `target_sha256`, unambiguous schema-declared `date`/`datetime` `observed_temporal`, and deterministic `checks[]` within `--max-rows`/`--max-bytes` and 16 KiB `observed_profile` limits without emitting raw cell values or PII. Schema-validated `.odkn/drift/<concept_id>.json` (only for concepts with local profileable distributions) and `.odkn/drift/_run.json` are written atomically, and `BundleVerifier` ingests them with zero `ODKN-W014` (drift profile/heartbeat validation) warnings.

## Technical Plan (Architecture)

### 1. Component Architecture & Data Flow

All new v0.4.1 components live inside `usecases/odkn/python/src/odkn/` with zero new required external dependencies, reusing existing internal helpers: `BundleFS` (path-confined bundle filesystem abstraction in `okf.py`), `resolve_bundle_path` / `parse_timestamp` / `_StrictYAML12Loader` (`okf.py`), `scan_ipi` / `sort_findings` / `ValidationOptions` (`validator.py`), `Finding` (`models.py`), `load_def_validator` (`schemas.py`), `format_rfc3339_utc` (`attestation.py`), and `BundleVerifier` / `DRIFT_PROFILE_MAX_BYTES` / `_validate_observed_profile` (`verifier.py`).

```text
                       +-----------------------------------------------+
                       |  CLI (cli.py + __main__.py)                   |
                       |   validate [--strict] [--check-crosswalk]     |
                       |   check-crosswalk [--strict]                  |
                       |   schema-index [--check] [--stdout]           |
                       |   profile [--concept] [--now] [--strict]      |
                       +------+----------------+----------------+------+
                              |                |                |
              +---------------+                |                +----------------+
              v                                v                                 v
+-------------------------+       +-------------------------+       +--------------------------+
| validator.py            |       | contracts.py            |       | profiler.py              |
|  - walk_concepts()      |       |  ContractSchemaAdapter  |       |  DistributionProfiler    |
|  - nav scan_ipi()       |<------|  Registry:              |------>|  Registry:               |
|  - crosswalk.py:        |       |   * frictionless        |       |   * csv (stdlib stream)  |
|    ODKN-E013 / W015     |       |   * odcs (v2/v3)        |       |  -> atomic .odkn/drift/  |
+-------------------------+       |   * openapi (3.x)       |       |     <cid>.json + _run    |
                                  |  render_schema_md()     |       +--------------------------+
                                  +------------+------------+
                                               |
                           +-------------------+-------------------+
                           v                                       v
              variables/index.md (plain ## Schema Index)   mcp_server.py: get_schema_markdown()
              (table-only splice, atomic write)            (BundleVerifier + read_verified_asset)
```

### 2. OKF §3.1/§8/§9/§11.2 Navigation Compliance & IPI Pass (`okf.py`, `validator.py`)

*   **`okf.py:walk_concepts(bundle, *, allow_typed_subdir_index: bool = False)`:** Enforce OKF §3.1/§3.2/§8/§11.2 strictly by default: skip root `README.md`, **all** `**/index.md` and `**/log.md` files (regardless of frontmatter, per `SPEC.md` §3.1 & §11.2), and any `.md` file lacking YAML frontmatter or a non-empty `type` field. When legacy federated catalogs store `type: Dataset` in `nodes/<node>/index.md`, callers may explicitly opt in via `allow_typed_subdir_index=True` (documented as a non-conformant compatibility escape hatch, never enabled by default).
*   **`okf.py:walk_navigation_files(bundle)`:** Return sorted bundle-relative paths of all `**/index.md` and `**/log.md` files (excluding `.odkn/` and `.git/`).
*   **`validator.py:validate_bundle_fs()`:** Run `scan_ipi()` over every file returned by `walk_navigation_files()`, emitting `ODKN-W006` (`IPI_DETECTED`) if hidden Unicode characters or HTML comments appear in any navigation file.

### 3. Standard-Agnostic Contract Schema IR & Registry (`contracts.py`)

Mirroring `VerificationProvider` and `ProviderRegistry` in `providers.py`, define a pluggable `ContractSchemaAdapter` protocol and `ContractAdapterRegistry`:

*   **Canonical IR (`ContractField` frozen dataclass):**
    `(contract_path: str, resource: str, field: str, raw_type: str, required: bool, description: str, field_format: str = "")` where `description` is capped at 160 characters in IR and `field_format` preserves temporal/semantic formats such as `date` or `date-time`.
*   **Protocol (`ContractSchemaAdapter`):**
    *   `name: str`
    *   `supports(standard: str, path: str, parsed: Any) -> bool` — `standard` is populated from each `x-odkn.contracts[]` or `x-odkn.metadata[]` entry's `standard` field, defaulting to `""` for structural auto-detection from `path` and `parsed`.
    *   `extract_fields(contract_path: str, parsed: Any, bundle: BundleFS, *, asset_reader=None, diagnostics=None) -> list[ContractField]`
    *   `resolve_fragment(fragment: str, fields: list[ContractField]) -> ContractField | None` — resolves dialect-native `Variable` `resource:` fragments with percent-decoding and RFC 6901 JSON Pointer `~1`/`~0` unescaping.
*   **Hardened YAML 1.2 / JSON Parsing (ADR D11 & `README.md` §6.3 rule 3):** Enforce a 4 MiB pre-read byte cap before parsing. Parse JSON with `json.loads()` and YAML with a hardened subclass of `okf.py:_StrictYAML12Loader` that rejects YAML aliases (preventing Billion-Laughs alias-expansion OOM DoS), rejects duplicate keys, and caps composed nodes (`<= 10_000`) and nesting depth (`<= 32`), raising `ContractParseError(ValueError)` on violation.
*   **Contract Discovery on Concepts:** `extract_concept_contract_fields()` discovers local contract paths strictly from ODKN frontmatter entries `x-odkn.contracts[]` and `x-odkn.metadata[]` (each entry's `path` and `standard`), resolves each via `resolve_bundle_path()`, deduplicates resolved schema paths and `(resource, field)` rows, and skips external `http(s)://` URIs without network I/O.
*   **Three Built-In Adapters (zero new dependencies):**
    1. **`frictionless`:** Matches `datapackage.yaml`/`.json` (presence of `resources` list or `standard` starting with `datapackage/`) or standalone `*.schema.json` (presence of `fields` list). Extracts embedded `resources[].schema.fields[]` or external `resources[].schema` resolved relative to the `datapackage.yaml` directory (rejecting `http(s)://` URLs, enforcing bundle confinement and the 4 MiB cap, and reading through `asset_reader` when supplied). For standalone `*.schema.json`, sets `ContractField.resource` by stripping `.schema.json` (`name.removesuffix(".schema.json")`, falling back to `Path(contract_path).stem`). `resolve_fragment()` supports `<resource>/<field>`, `#/fields/<field>`, and `#<field>` (for standalone schemas).
    2. **`odcs`:** Matches ODCS v3 (`apiVersion` + `kind == "DataContract"` + `schema` list) and ODCS v2 (`apiVersion` + `dataset` list). Extracts v3 `schema[].name` + `schema[].properties[].{name, logicalType|physicalType, required, description}` and v2 `dataset[].table` + `dataset[].columns[].{column, logicalType|physicalType, isNullable, description}` (mapping `required = (isNullable is False)`). `resolve_fragment()` supports RFC 6901 JSON Pointers (`#/schema/<table>/properties/<col>`, `#/dataset/<table>/columns/<col>`) and `<table_name>/<column_name>`.
    3. **`openapi`:** Matches OpenAPI 3.x (`openapi` string starting with `"3."` + `components.schemas` mapping). Extracts `components.schemas.<Model>.properties.<field>` normalizing OpenAPI 3.1 array types (e.g., `["string", "null"]` -> `"string"`), preserving `format` in `field_format`, and reading `required[]`. `resolve_fragment()` supports `#/components/schemas/<Model>/properties/<field>` and `<Model>/<field>`.
*   **Registry & Extensibility:** `ContractAdapterRegistry.register()` validates protocol conformance and rejects duplicate names or silent shadowing of built-in adapters (mirroring `ProviderRegistry`). External packages (e.g., **DDI-Lifecycle**, **Croissant**, **STAC**) register custom adapters without modifying `odkn` core. Unsupported constructs or remote `$ref` URIs emit a structured diagnostic without raising or performing network I/O.

### 4. Dual Agent-Readable Markdown Surface (`contracts.py`, `cli.py`, `mcp_server.py`)

One pure deterministic renderer `render_schema_markdown(fields, local_variables, *, derived_notice: bool = False)` formats:

```markdown
## Schema Index

| Resource | Column | Type | Local Variable | Relation |
| :--- | :--- | :--- | :--- | :--- |
| `presupuesto_muestra` | `partida_codigo` | `string` | [partida_codigo.md](partida_codigo.md) | `dct:conformsTo` -> `/classifications/clasificador_presupuestario.md` |
```

*   **Variable Relation Column:** Populated from matching local `Variable` concepts' `x-odkn.relations[]` entries (`{predicate, path | ref}`) where `predicate in {"dct:conformsTo", "skos:exactMatch", "skos:closeMatch"}`. When multiple relations exist, they are sorted canonically and joined with `; `.
*   **Security & Determinism:** Every rendered cell strips `<!--` and `-->` in a loop until fixed point (blocking nested `<!<!--` smuggling), removes/escapes backticks (`` ` ``) and angle brackets (`<`, `>`), flattens `\r`/`\n` to spaces, strips leading `#`, escapes Markdown `|` pipes, and sorts rows canonically by `(resource, field)`. As a post-condition, the final rendered string is checked by `scan_ipi()`: if any IPI pattern remains, the renderer raises `ValueError` (CLI exits `1`; MCP fails closed with `-32000`).
*   **Disk Surface (`odkn schema-index`):**
    *   **Layout Resolution (Generic):** Groups local `Variable` concepts by their parent `variables/` directory (or targets `<contract_dir>/variables/index.md` / root `variables/index.md` when no `variables/` directory exists yet), avoiding any hardcoded catalog layout assumptions such as `nodes/<node>/` in core SDK code.
    *   **Table-Only Splicing:** Creates `variables/index.md` without YAML frontmatter if missing. When updating an existing file, uses a fenced-code-block-aware scanner to locate `## Schema Index` and replaces **only** the GFM table block immediately under it (stopping at the next `^#{1,2}\s` heading or non-table prose/subsection), preserving all human prose and `###` subsections above and below.
    *   **Atomic Writes:** Validates parent directories against symlink escapes, creates temp files in the same directory as the target, and replaces via `os.replace()`. Never mutates root `index.md` or any signed concept `.md` (`ADR D10`).
    *   **CLI Integration:** `odkn schema-index <bundle> [--check] [--stdout] [--json]` — exit `0` on success/up-to-date, `1` if `--check` finds missing/stale `variables/index.md` or IPI error, `2` on immutable archive (`.tar.gz`/`.zip`).
*   **MCP Surface (`MCPServer` `get_schema_markdown(concept_id)`):**
    *   Registered in `tools/list` and handled in `tools/call`.
    *   **Trust, Anti-Oracle & TLP High-Water-Mark:** Gates via `BundleVerifier.get_concept_body(concept_id)` (enforcing `can_serve_concept()`, degraded-layer checks, and uniform `-32000` `"resource unavailable or unauthorized"` errors when `MinTrust` is `production`/`regulated` or concept/bundle is `>= TLP:AMBER`, per `ADR D16`). Filters linked local `Variable` concepts through `BundleVerifier.can_serve_concept()` before rendering.
    *   **Verified Contract Bytes & Memoization:** Under `production`/`regulated` (or whenever a contract path is present in `item.verified_hashes`), reads the contract and any external Frictionless `resources[].schema` bytes through `BundleVerifier.read_verified_asset()` (failing closed with `-32000` if unattested or SHA-256 mismatched). Memoizes parsed `ContractField` lists in `MCPServer` keyed by `(contract_rel, sha256)` while re-evaluating TLP/Variable filtering per request.
    *   **Bounded Response with TLP Guardrails:** Aggregates the TLP high-water mark across the target concept and all included local `Variable` concepts (`max(..., key=tlp_rank)`, `restricted = any(...)`, `allow_external_llm_context = all(...)`). Caps rendered Markdown at `32 KiB` (`MCP_SCHEMA_MARKDOWN_MAX_BYTES`) / `500` fields on complete table-row boundaries (setting `"truncated": true` when capped) and returns `{ "concept_id", "markdown", "derived": true, "signed": false, "truncated": bool, "tlp", "restricted", "allow_external_llm_context" }` (`ADR D14`, `README.md` §10.1 rule 3), synthesizing the schema view even when `variables/index.md` is absent from the bundle (OKF §8). Concepts with zero contracts return an empty table under `## Schema Index` (`truncated: false`).

### 5. Deterministic Crosswalk & Variable Validation (`crosswalk.py`, `validator.py`, `cli.py`, `__main__.py`)

Allocate free diagnostic codes **`ODKN-E013`** (errors) and **`ODKN-W015`** (warnings) and add `check_crosswalk: bool = False` to `ValidationOptions` (keeping existing golden conformance test assertions unchanged by default):

*   **`Crosswalk` CSV Validation (on every `type == "Crosswalk"` concept with a local CSV distribution, streaming via `csv.DictReader` under configurable `max_rows` / `max_bytes` caps, default `200_000` rows / `10 MiB`):**
    *   Exceeding `max_rows` or `max_bytes` emits `ODKN-E013` (`CROSSWALK_CAP_EXCEEDED`) rather than silently passing truncated files.
    *   Required columns: `source_code`, `target_code`, `valid_from`, `valid_to`, `cardinality`. Ragged rows (missing columns or `None in row` overflow) emit `ODKN-E013` (`CROSSWALK_ROW_MALFORMED`).
    *   `cardinality` enum (aligned with **W3C XKOS** correspondence semantics): `{"1:1", "1:N", "N:1", "M:N", "1:0", "0:1"}` (`ODKN-E013` / `CROSSWALK_CARDINALITY_INVALID`). Empty `source_code` is permitted only for `0:1`; empty `target_code` is permitted only for `1:0`; all other cardinalities require non-empty codes (`ODKN-E013` / `CROSSWALK_CODE_EMPTY`).
    *   Temporal intervals `[valid_from, valid_to)`: `valid_from` must be non-empty and parseable via `okf.parse_timestamp()`; non-empty `valid_to` must be parseable and satisfy `valid_from < valid_to` (`ODKN-E013` / `CROSSWALK_INTERVAL_INVALID`). Enforce non-overlap on every `(source_code, target_code)` pair (`ODKN-E013` / `CROSSWALK_OVERLAP`), AND enforce non-overlap on `source_code` across `1:1`/`1:0` rows (and disallow mixing `1:1` with `1:N`/`M:N` on overlapping intervals for the same `source_code`).
    *   **Sweep-line weight conservation ($O(N \log N)$ time, $O(N)$ memory bounded by cap):** For every `source_code` with `1:N` or `M:N` rows (using optional CSV column `weight`), collect all boundary timestamps `[t_i, t_{i+1})`. On each active sub-interval: if `weight` is partially present, emit `ODKN-E013` (`CROSSWALK_WEIGHT_PARTIAL`); if all `1:N`/`M:N` rows omit `weight`, emit `ODKN-W015` (`CROSSWALK_WEIGHT_MISSING`); otherwise reject non-finite or `<= 0` or `> 1` weights (`ODKN-E013` / `CROSSWALK_WEIGHT_INVALID`) and assert `abs(sum(Decimal(w)) - Decimal("1")) <= Decimal("1e-6")` (`ODKN-E013` / `CROSSWALK_WEIGHT_SUM_INVALID`).
    *   **`rule_ref` safety:** Optional column pointing to a bundle-local Markdown note explaining a split/merge rule. When present, validate via `resolve_bundle_path()` (bundle-confined `*.md`, no `..`, no URL schemes), `bundle.exists()`, and `scan_ipi()` (`ODKN-E013` / `CROSSWALK_RULE_REF_INVALID`).
    *   **IPI & CSV formula injection:** Run `scan_ipi()` on all CSV string cells (`ODKN-E013` / `CROSSWALK_IPI_DETECTED`); emit `ODKN-W015` (`CROSSWALK_FORMULA_CELL`) on cells starting with `=`, `+`, `@`, `\t`, `\r`, or `-` unless the full cell matches pure numeric `^-[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$`. Diagnostics report `(path, row, column, subcode)` without echoing raw cell values.
*   **`Variable` Contract Binding Validation:** For every `type == "Variable"` concept with a local `resource: <contract>#<fragment>`, skip external `http(s)://` URIs without network I/O, resolve `<contract>` via `resolve_bundle_path()`, extract fields via `ContractAdapterRegistry`, and resolve `<fragment>` via `adapter.resolve_fragment(fragment, fields)` (`ODKN-E013` / `VARIABLE_COLUMN_NOT_FOUND`).
*   **CLI Integration (`cli.py` + `src/odkn/__main__.py`):**
    *   `odkn validate <bundle> [--strict] [--check-crosswalk] [--json]`: exit `0` when clean (or warnings-only without `--strict`); exit `1` on any error, or on any error/warning when `--strict` is set.
    *   `odkn check-crosswalk <bundle> [--strict] [--json]`: thin alias invoking `validate_crosswalks_and_variables()` with identical `0`/`1` exit codes.
    *   `src/odkn/__main__.py`: delegates to `odkn.cli:main` so `python3 -m odkn ...` matches the installed console script.

### 6. Pluggable Offline Local Profiler (`profiler.py`, `cli.py`)

*   **Protocol (`DistributionProfiler`) & Minimal `ProfilerRegistry`:**
    *   `name: str`, `supports(media_type: str, path: str) -> bool`, `profile(bundle, rel_path, *, fields, max_rows, max_bytes, now) -> ProfileResult` (frozen dataclass with `observed_profile: dict[str, Any]` and `target_sha256: str | None`).
    *   `ProfilerRegistry.register()` mirrors `ContractAdapterRegistry` (protocol validation, no duplicate/built-in shadowing).
    *   **Built-In `CSVDistributionProfiler` (stdlib `csv` + streaming `hashlib.sha256`):**
        *   Streams rows in $O(1)$ memory up to `--max-rows` (default `500_000`) and `--max-bytes` (default `50 MiB`), computing SHA-256 incrementally during the bounded stream (`target_sha256` is populated when the full file is read, or `null` if truncated by `--max-bytes`; `probe_sha256` is omitted for local files). When `--max-rows` truncates, sets `row_count: null` and emits a `row-cap-reached` check.
        *   Emits structural-only facts matching `odkn-drift.schema.json#/$defs/observedProfile`: `profiled_at`, `row_count`, `byte_size`, deterministic `checks[]` (e.g., `crosswalk-integrity` invoking `crosswalk.py` with the profiler's `max_rows`/`max_bytes`), and `observed_temporal` (`{start, end}`) **only** when a single unambiguous `date`/`datetime` column is declared in `ContractField` IR and yields at least one parseable timestamp (omitted when empty, unparseable, or when multiple unrelated date columns exist, preventing accidental mixing of PII dates such as `birth_date` with event dates). Never emits raw string values or PII.
        *   **Drift Field Mappings:** `distributionDrift.target_ref` uses the distribution's `ref` or bundle-relative `path`; `conceptDrift.status` is `"drifted"` if any local distribution's computed `target_sha256` differs from its declared frontmatter `sha256`, else `"ok"`.
        *   **Size Cap & Schema Validation:** Enforces `verifier.py:DRIFT_PROFILE_MAX_BYTES` (`16 KiB`) with deterministic progressive shedding (`checks[]` tail -> `gap_intervals` tail with `gaps_truncated: true` -> fail validation if still `> 16 KiB`), reusing `verifier.py:_validate_observed_profile()` and `load_def_validator("odkn-drift", "conceptDrift" | "runHeartbeat")` before writing.
*   **Heartbeat `_run.json` & Clean-Git / Tree-Hash Fallback:** Runs `git -C <bundle_root> status --porcelain -- .`; emits `git -C <bundle_root> rev-parse HEAD` only when `git` succeeds and the working tree is clean. Otherwise (non-git directory, missing `git` binary, empty repo, or dirty tree), computes a deterministic 64-hex SHA-256 hash over sorted `(rel_path, sha256)` of all bundle files explicitly excluding `.odkn/` and `.git/` (preventing self-mutation and satisfying `^[a-fA-F0-9]{40,64}$`).
*   **Atomic Writes & Safety:** Validates `concept_id` via `validate_concept_id()`, verifies parent directories against symlink escapes, writes `.odkn/drift/<concept_id>.json` only for concepts with at least one local profileable distribution (skipping remote-only concepts without creating empty drift files), and always writes `.odkn/drift/_run.json` using same-directory temp files + `os.replace()`, never touching `.md` files (`ADR D10`).
*   **CLI Integration:** `odkn profile <bundle> [--concept <id>] [--now <RFC3339>] [--max-rows N] [--max-bytes N] [--strict] [--json]` — exit `0` on success; exit `1` if `--strict` is set and any non-profileable/unsupported distribution is skipped or a validation error occurs; exit `2` on immutable archives (`.tar.gz`/`.zip`).

## Alternatives Considered

### Alternative A: HTML Comment Sentinel Markers (`<!-- odkn:schema-index:start/end -->`) in `variables/index.md`

*   **Pros:** Invisible in rendered GitHub Markdown while marking machine-owned boundaries.
*   **Cons:** Conflicts with `validator.py:scan_ipi()` (`HTML_COMMENT_RE` flags all `<!-- ... -->` as `ODKN-W006`). Adding a marker allowlist introduces comment-breakout smuggling risk (`--> payload <!--`) that stays hidden in rendered diffs while remaining visible to LLMs.
*   **Reason for Rejection:** Plain Markdown headings (`## Schema Index` per OKF §8) with table-only replacement avoid HTML comment smuggling and keep `scan_ipi()` strict across all navigation files.

### Alternative B: Hardcoded Frictionless-Only Contract Parser Without a Pluggable Registry

*   **Pros:** ~30 fewer lines of code when only `datapackage.yaml` is present.
*   **Cons:** Couples `odkn` core to a single contract standard, forcing users with ODCS, OpenAPI, DDI-Lifecycle, or Croissant contracts to fork `odkn` or duplicate schemas in Markdown.
*   **Reason for Rejection:** ODKN's SDK must remain standard-agnostic (mirroring `providers.py`); a lightweight `ContractSchemaAdapter` protocol with three built-in adapters (`frictionless`, `odcs`, `openapi`) adds minimal code while keeping the SDK extensible.

### Alternative C: Heuristic `observed_bbox` / `gap_intervals` & Soft-Imported `pyarrow`/`duckdb` Inside `odkn profile`

*   **Pros:** Profiles Parquet files and spatial bounding boxes out of the box when optional engines are installed.
*   **Cons:** Guessing date/lat/lon columns from arbitrary CSV headers is fragile; soft-importing analytical engines contradicts `ADR D9`'s minimal SDK boundary, creates dual-environment test skew, and exposes `odkn profile` to Parquet decompression bombs.
*   **Reason for Rejection:** Deterministic stdlib CSV streaming plus a pluggable `DistributionProfiler` protocol avoids optional analytical dependencies, bounds memory to $O(1)$, and avoids Parquet decompression exposure while allowing downstream runtimes to plug in Parquet/GeoParquet/GeoServer profilers.

### Alternative D: Checking `Crosswalk` Non-Overlap Only on `source_code` (or Exact Interval Tuples)

*   **Pros:** Simpler `dict` grouping without sweep-line logic.
*   **Cons:** Enforcing non-overlap on `source_code` alone breaks valid `1:N` and `M:N` splits; summing weights only on exact `(source_code, valid_from, valid_to)` tuples misses partial overlaps where total weight deviates from `1.0` on sub-intervals.
*   **Reason for Rejection:** `(source_code, target_code)` non-overlap (plus `source_code` non-overlap on `1:1`/`1:0`) combined with an $O(N \log N)$ sweep-line `Decimal` weight-sum check per `source_code` detects partial-overlap weight-conservation violations on every active sub-interval.

## Non-Functional Requirements

*   **Security & Privacy:**
    *   All `**/index.md` and `**/log.md` files are scanned by `scan_ipi()` in `validate_bundle_fs()`.
    *   Contract YAML parsing uses a hardened `_StrictYAML12Loader` subclass rejecting aliases, duplicate keys, `> 10_000` composed nodes, and nesting depth `> 32` under a 4 MiB pre-read cap.
    *   All contract-derived strings rendered by `render_schema_markdown()` strip `<!--`/`-->` to fixed point, escape/strip backticks and angle brackets, flatten newlines, strip leading `#`, escape `|`, and pass a final `scan_ipi()` post-condition.
    *   MCP `get_schema_markdown()` enforces `BundleVerifier.get_concept_body()`, `read_verified_asset()` SHA-256 verification under `production`/`regulated`, TLP high-water-mark headers (`tlp`, `restricted`, `allow_external_llm_context`), uniform `-32000` anti-oracle errors, and a `32 KiB` / `500`-field response cap.
    *   All resolved paths (`<contract>`, CSV distributions, `rule_ref`, `.odkn/drift/` outputs) are confined inside the bundle root via `resolve_bundle_path()` / `BundleFS._safe_path()` with parent-directory symlink checks, rejecting symlink escapes and remote `$ref` fetches.
    *   `odkn profile` emits structural-only aggregates (zero raw cell values or PII samples), and `crosswalk.py` never echoes raw CSV cell values in diagnostics.
*   **Performance & Resource Ceilings:**
    *   Crosswalk CSV validation streams rows via stdlib `csv` under a default 10 MiB / 200k-row cap (`ODKN-E013` on overflow), using $O(N \log N)$ sweep-line checks and $O(N)$ memory bounded by the cap.
    *   `odkn profile` streams CSV rows in $O(1)$ memory under configurable `--max-rows` (`500_000`) and `--max-bytes` (`50 MiB`) ceilings.
    *   Emitted `observed_profile` objects are capped at `16 KiB` (`DRIFT_PROFILE_MAX_BYTES`) with deterministic progressive shedding and validated against `odkn-drift.schema.json` before atomic `os.replace()` write.
*   **Backward Compatibility & Rollout:**
    *   Zero new required dependencies in `pyproject.toml`. Zero changes to `SPEC.md` or `usecases/odkn/schema/*.json`.
    *   `ValidationOptions.check_crosswalk` defaults to `False` so existing golden conformance test suite assertions remain intact; all 53 baseline pytest tests continue to pass.

## Additional Resources

*   OKF v0.3 Specification (§3.1, §8, §9, §11.2): [`SPEC.md`](../../SPEC.md)
*   ODKN Architecture & ADRs (D9, D10, D11, D14, D16): [`usecases/odkn/README.md`](../../usecases/odkn/README.md)
*   ODKN Operational Methodology (v1): [`usecases/odkn/METHODOLOGY.md`](../../usecases/odkn/METHODOLOGY.md)
*   ODKN Pluggable Verification Provider Pattern: [`usecases/odkn/python/src/odkn/providers.py`](../../usecases/odkn/python/src/odkn/providers.py)
*   External Standards: [Frictionless Data Package v2 / Table Schema](https://datapackage.org/), [Open Data Contract Standard (ODCS)](https://bitol-io.github.io/open-data-contract-standard/), [OpenAPI 3.x](https://spec.openapis.org/oas/latest.html), [W3C DCAT](https://www.w3.org/TR/vocab-dcat-3/), [Dublin Core Terms (`dct:`)](https://www.dublincore.org/specifications/dublin-core/dcmi-terms/), [W3C SKOS](https://www.w3.org/TR/skos-reference/), [W3C XKOS](https://rdf-vocabulary.ddialliance.org/xkos.html), [FIRST TLP 2.0](https://www.first.org/tlp/), [RO-Crate](https://www.researchobject.org/ro-crate/).

## Future Improvements (Phase 2)

*   **External `DistributionProfiler` & `ContractSchemaAdapter` Plugins:** Community packages implementing Parquet/GeoParquet/GeoServer profilers and DDI-Lifecycle / Croissant / STAC contract adapters via the v0.4.1 registries.
*   **Pre-Sign `odkn vendor` & Derived RO-Crate Projection:** Opt-in external ODKN concept freezing (`.odkn/externals/` + `.odkn/externals.json`) and read-only `ro-crate-metadata.json` export in `odkn pack`.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create/Modify

#### 1. `usecases/odkn/python/src/odkn/okf.py` (Modify) & `usecases/odkn/python/src/odkn/attestation.py` (Modify)
*   **Type / Scope:** Core OKF bundle walker and attestation concept discovery.
*   **Proposed Changes:**
    *   In `okf.py`:
        *   Extract shared helpers `is_reserved_nav_path(rel: str, *, allow_typed_subdir_index: bool = False) -> bool` and `is_concept_frontmatter(fm: Mapping[str, Any]) -> bool` (requires non-empty string `type`).
        *   Update `walk_concepts(bundle, *, allow_typed_subdir_index: bool = False)` to exclude root `README.md`, all `**/index.md` and `**/log.md` files (per OKF §3.1/§11.2), and any `.md` lacking YAML frontmatter or a non-empty `type` field. When `allow_typed_subdir_index=True`, allow subdirectory `index.md` files that explicitly declare a non-empty `type` (legacy compatibility opt-in).
        *   Add `walk_navigation_files(bundle: BundleFS) -> list[str]` returning sorted relative paths of all `**/index.md` and `**/log.md` files while excluding any path containing a dot-prefixed segment (`any(part.startswith(".") for part in rel.split("/"))`).
    *   In `attestation.py`:
        *   Update `verify_bundle_fs()` concept discovery (lines 1022–1041) to apply `okf.py`'s shared concept-path/frontmatter filtering helpers (preserving `_read_control_plane()` 4 MiB bounds) so `BundleVerifier.verify_all()` and `MCPServer` exclude all `**/index.md` and `**/log.md` navigation files consistently.

#### 2. `usecases/odkn/python/src/odkn/contracts.py` (Create)
*   **Type / Scope:** Standard-agnostic contract schema extraction and Markdown renderer (zero new dependencies).
*   **Proposed Changes:**
    *   Define `ContractParseError(ValueError)` raised on YAML alias/duplicate-key/node-cap/depth-cap or 4 MiB pre-read violations (callers map it to `ODKN-E013` / `CONTRACT_PARSE_ERROR` in `crosswalk.py`, exit `1` in `cli.py`, and `-32000` in `mcp_server.py`).
    *   Define frozen dataclasses `ContractField(contract_path: str, resource: str, field: str, raw_type: str, required: bool, description: str, field_format: str = "")` (enforcing `description[:160]` in `__post_init__` via `object.__setattr__`) and `VariableBinding(rel_path: str, relations: tuple[str, ...])`.
    *   Implement `_HardenedContractYAMLLoader(_StrictYAML12Loader)` rejecting YAML aliases, duplicate keys, `> 10_000` nodes, and nesting depth `> 32` under a 4 MiB pre-read cap.
    *   Define `ContractSchemaAdapter` `Protocol` (`name: str`, `supports(standard: str, path: str, parsed: Any) -> bool`, `extract_fields(contract_path: str, parsed: Any, bundle: BundleFS, *, asset_reader: Callable[[str], bytes] | None = None, diagnostics: list[Finding] | None = None) -> list[ContractField]`, `resolve_fragment(fragment: str, fields: list[ContractField]) -> ContractField | None`) and `ContractAdapterRegistry` (`register` with protocol/non-shadowing checks, `get(name: str)`, `resolve(standard: str, path: str, parsed: Any)` in registration order, zero-arg factory `default_contract_registry()`):
        *   `FrictionlessContractAdapter`: `datapackage.yaml`/`.json` (embedded or external `schema:` resolved relative to `datapackage.yaml` dir, rejecting `http(s)://`, 4 MiB cap) and standalone `*.schema.json` (setting `resource = name.removesuffix(".schema.json")` when ending with `.schema.json`, else `Path(contract_path).stem`).
        *   `ODCSContractAdapter`: ODCS v3 (`apiVersion` + `kind == "DataContract"` + `schema[].properties[]`) and ODCS v2 (`apiVersion` + `dataset[].columns[]` with `required = (isNullable is False)`); RFC 6901 JSON Pointer `resolve_fragment()`.
        *   `OpenAPIContractAdapter`: OpenAPI 3.x `components.schemas.<Model>.properties` normalizing 3.1 array `type` and preserving `format` in `field_format`; JSON Pointer `resolve_fragment()`.
    *   Implement `extract_concept_contract_fields(bundle: BundleFS, concept: ConceptEntry, registry: ContractAdapterRegistry, *, asset_reader: Callable[[str], bytes] | None = None) -> tuple[list[ContractField], list[Finding]]` discovering local contracts strictly from `x-odkn.contracts[]` and `x-odkn.metadata[]` (`path` + `standard`), deduplicating resolved schema paths and `(resource, field)` rows, and skipping external `http(s)://` URIs.
    *   Implement `render_schema_markdown(fields: Sequence[ContractField], local_variables: Mapping[tuple[str, str], VariableBinding], *, link_base_dir: str | None = None, derived_notice: bool = False) -> str`:
        *   Formats `Variable` links relative to `link_base_dir` (for disk `variables/index.md`) or bundle-relative `/path` when `link_base_dir is None` (for MCP), and renders `x-odkn.relations[]` (`predicate in {"dct:conformsTo", "skos:exactMatch", "skos:closeMatch"}`) sorted and joined with `; `.
        *   When `derived_notice=True`, prepends `> _Unsigned derived view synthesized from local data contract._` immediately under `## Schema Index`.
        *   Sanitizes every cell (fixed-point `<!--`/`-->` stripping, backtick/angle-bracket/pipe/newline escaping) and asserts a final `scan_ipi()` post-condition.
    *   Implement `update_variables_index_markdown(existing_text: str, rendered_section: str) -> str`: fenced-code-aware scanner replacing only the GFM table block under `## Schema Index` (inserting immediately under `## Schema Index` if no table exists yet, or appending `rendered_section` to EOF if `## Schema Index` is absent; never adding frontmatter or HTML comments).
    *   Implement `sync_schema_indexes(bundle_root: str | Path, *, check: bool = False, stdout_only: bool = False, registry: ContractAdapterRegistry | None = None) -> dict[str, Any]`:
        *   Resolves target `variables/index.md` directories by grouping local `Variable` concepts by their `variables/` parent directory; if no `variables/` directory exists yet, targets `<first_contract_dir>/variables/index.md` or root `variables/index.md`.
        *   Validates parent symlinks, writes atomically via same-directory temp file + `os.replace()`, rejects immutable archives (exit `2`), and returns `{"targets": [{"path": str, "status": "unchanged" | "updated" | "created" | "stale", "markdown": str}], "stale": bool}`. When `--stdout` runs on multiple targets, prefixes each section with `### <rel_path>`; when combined with `--check`, exits `1` if `stale` is `True`.

#### 3. `usecases/odkn/python/src/odkn/crosswalk.py` (Create)
*   **Type / Scope:** Deterministic `Crosswalk` CSV and `Variable` contract-binding validator.
*   **Proposed Changes:**
    *   Implement `validate_crosswalks_and_variables(bundle: BundleFS, *, registry: ContractAdapterRegistry | None = None, max_rows: int = 200_000, max_bytes: int = 10 << 20) -> list[Finding]` (populating `Finding.subcode` for every subcode):
        *   Discovers local CSV distributions from `x-odkn.distributions[]` (`path` local, `media_type == "text/csv"` or `.csv` suffix); missing local file emits `ODKN-E013` / `CROSSWALK_FILE_MISSING`.
        *   Streams rows via `csv.DictReader` under `max_rows`/`max_bytes` caps, emitting `ODKN-E013` / `CROSSWALK_CAP_EXCEEDED` on overflow.
        *   Validates required columns (`source_code`, `target_code`, `valid_from`, `valid_to`, `cardinality`) and rejects ragged rows (`None in row` or missing columns) with `ODKN-E013` / `CROSSWALK_ROW_MALFORMED`.
        *   Validates `cardinality` enum (`1:1|1:N|N:1|M:N|1:0|0:1`, `ODKN-E013` / `CROSSWALK_CARDINALITY_INVALID`) and per-cardinality non-empty codes (`ODKN-E013` / `CROSSWALK_CODE_EMPTY`).
        *   Validates `[valid_from, valid_to)` (`valid_from < valid_to`, `ODKN-E013` / `CROSSWALK_INTERVAL_INVALID`), `(source_code, target_code)` non-overlap, and `source_code` non-overlap for `1:1`/`1:0` (`ODKN-E013` / `CROSSWALK_OVERLAP`).
        *   Runs `O(N log N)` sweep-line `Decimal` conservation on optional CSV column `weight` for `1:N`/`M:N` rows: on each active sub-interval, either all active rows omit `weight` (`ODKN-W015` / `CROSSWALK_WEIGHT_MISSING`) or all specify valid `(0, 1]` weights (`ODKN-E013` / `CROSSWALK_WEIGHT_PARTIAL` or `CROSSWALK_WEIGHT_INVALID`) summing to `1.0 ± 1e-6` (`ODKN-E013` / `CROSSWALK_WEIGHT_SUM_INVALID`).
        *   Validates optional `rule_ref` confinement (`resolve_bundle_path` + `bundle.exists()` + `scan_ipi()`, `ODKN-E013` / `CROSSWALK_RULE_REF_INVALID`), CSV cell `scan_ipi()` (`ODKN-E013` / `CROSSWALK_IPI_DETECTED`), and strict formula-injection regex (`ODKN-W015` / `CROSSWALK_FORMULA_CELL`) without echoing raw cell values.
        *   Validates `Variable` local `resource: <contract>#<fragment>` bindings via `ContractAdapterRegistry` and `adapter.resolve_fragment()` (`ODKN-E013` / `VARIABLE_FRAGMENT_MISSING` if `#` absent; `ODKN-E013` / `VARIABLE_COLUMN_NOT_FOUND` if unresolved; `ODKN-E013` / `CONTRACT_PARSE_ERROR` on `ContractParseError`).

#### 4. `usecases/odkn/python/src/odkn/profiler.py` (Create)
*   **Type / Scope:** Pluggable offline local profiler emitting `.odkn/drift/<concept_id>.json` and `_run.json`.
*   **Proposed Changes:**
    *   Define frozen dataclass `ProfileResult(observed_profile: dict[str, Any], target_sha256: str | None)`, `DistributionProfiler` `Protocol` (`name: str`, `supports(media_type: str, path: str) -> bool`, `profile(bundle: BundleFS, rel_path: str, *, fields: Sequence[ContractField], max_rows: int, max_bytes: int, now: datetime) -> ProfileResult`), and `ProfilerRegistry` (`register` with protocol/non-shadowing checks, `get(name: str)`, `resolve(media_type: str, path: str)` in registration order, zero-arg factory `default_profiler_registry()`).
    *   Implement built-in `CSVDistributionProfiler`:
        *   Streams rows in `O(1)` memory via stdlib `csv` + incremental `hashlib.sha256` under `max_rows`/`max_bytes` caps, setting `row_count: None` + `row-cap-reached` check on row truncation and `target_sha256: None` on byte truncation.
        *   Emits structural-only `observed_profile` (`profiled_at` via `attestation.py:format_rfc3339_utc`, `row_count`, `byte_size`, single-unambiguous-date `observed_temporal`, and `checks[]`) capped at `DRIFT_PROFILE_MAX_BYTES` (16 KiB) with progressive shedding reusing `verifier.py:_validate_observed_profile()`.
    *   Implement `profile_bundle_dir(bundle_root: str | Path, *, concept_id: str | None = None, now: datetime | None = None, max_rows: int = 500_000, max_bytes: int = 50 << 20, strict: bool = False, registry: ProfilerRegistry | None = None, contract_registry: ContractAdapterRegistry | None = None) -> dict[str, Any]`:
        *   Profiles only concepts with local profileable distributions (`x-odkn.distributions[]` with local `path`), running `crosswalk-integrity` checks inside `profile_bundle_dir()` when `concept.type == "Crosswalk"` (forwarding `max_rows`/`max_bytes`).
        *   When `--concept <id>` does not exist, raises `KeyError` (CLI exits `1`). When `strict=True` and any local distribution has no matching profiler, aborts without writing `_run.json` and exits `1`.
        *   Resolves `git_main_sha` from `git -C <bundle_root> status --porcelain -- .` + `rev-parse HEAD` when clean, else computes deterministic 64-hex SHA-256 over `f"{rel_path}\0{sha256}\n"` for all sorted regular non-symlink bundle files excluding any dot-prefixed path segment.
        *   Validates `conceptDrift` and `runHeartbeat` against `load_def_validator("odkn-drift", ...)`, writes atomically via same-directory temp files + parent-symlink checks + `os.replace()`, and returns `{"run_heartbeat": dict, "profiled": list[str], "skipped": list[dict], "warnings": list[str]}`.

#### 5. `usecases/odkn/python/src/odkn/validator.py` (Modify) & `usecases/odkn/python/src/odkn/client.py` (Modify)
*   **Type / Scope:** Bundle validator and Python SDK client integration.
*   **Proposed Changes:**
    *   In `validator.py`: add `check_crosswalk: bool = False` to `ValidationOptions`; add a dedicated `scan_ipi()` pass over `walk_navigation_files(bundle)` in `validate_bundle_fs()` emitting `ODKN-W006` (`IPI_DETECTED`); invoke `validate_crosswalks_and_variables(bundle)` when `opts.check_crosswalk` is `True`.
    *   In `client.py`: add optional `check_crosswalk: bool = False` parameter to `ODKNClient.validate()` forwarding to `ValidationOptions`.

#### 6. `usecases/odkn/python/src/odkn/mcp_server.py` (Modify)
*   **Type / Scope:** Read-only MCP Markdown schema tool.
*   **Proposed Changes:**
    *   Register `get_schema_markdown` in `tools/list` and handle `tools/call` for `get_schema_markdown(concept_id)`.
    *   Gate via `self.verifier.get_concept_body(cid)` with uniform `-32000` anti-oracle errors (`ADR D16`), read contract and external schema bytes via `self.verifier.read_verified_asset()` under `production`/`regulated` (or when present in `item.verified_hashes`), catch `(PermissionError, KeyError, ValueError, ContractParseError)` to return `-32000` via `self._format_error()`, memoize parsed `ContractField` IR keyed by `(contract_rel, sha256)`, and filter linked local `Variable` concepts via `self.verifier.can_serve_concept()`.
    *   Compute the TLP high-water mark across the target concept and all included local `Variable` concepts (`max(..., key=tlp_rank)`, `restricted = any(...)`, `allow_external_llm_context = all(...)`), cap rendered Markdown at `32 KiB` / `500` fields on complete table-row boundaries (returning an empty table under `## Schema Index` with `truncated: False` when a concept has zero contracts), and return `{"concept_id": str, "markdown": str, "derived": True, "signed": False, "truncated": bool, "tlp": str, "restricted": bool, "allow_external_llm_context": bool}`.

#### 7. `usecases/odkn/python/src/odkn/__main__.py` (Create), `usecases/odkn/python/src/odkn/cli.py` (Modify), and `usecases/odkn/python/src/odkn/__init__.py` (Modify)
*   **Type / Scope:** CLI surface, `python3 -m odkn` entrypoint, and public SDK exports.
*   **Proposed Changes:**
    *   `usecases/odkn/python/src/odkn/__main__.py` (Create): invoke `odkn.cli:main`.
    *   `usecases/odkn/python/src/odkn/cli.py` (Modify):
        *   Import `SEVERITY_WARNING` alongside `SEVERITY_ERROR`; add orthogonal `--strict` (exit `1` on errors OR warnings) and `--check-crosswalk` flags to `validate_cmd`.
        *   Add `check-crosswalk <bundle> [--strict] [--json]` subcommand (alias for `validate --check-crosswalk` running only `crosswalk.py` checks).
        *   Add `schema-index <bundle> [--check] [--stdout] [--json]` subcommand (exit `0` clean, `1` stale/error, `2` immutable archive).
        *   Add `profile <bundle> [--concept <id>] [--now <RFC3339>] [--max-rows <int>] [--max-bytes <int>] [--strict] [--json]` subcommand (exit `0` clean, `1` error/strict-skip/missing-concept, `2` immutable archive).
    *   `usecases/odkn/python/src/odkn/__init__.py` (Modify): export `ContractField`, `ContractParseError`, `ContractSchemaAdapter`, `ContractAdapterRegistry`, `default_contract_registry`, `VariableBinding`, `render_schema_markdown`, `sync_schema_indexes`, `validate_crosswalks_and_variables`, `ProfileResult`, `DistributionProfiler`, `ProfilerRegistry`, `default_profiler_registry`, and `profile_bundle_dir`.

#### 8. `usecases/odkn/python/tests/test_v041_operational_tooling.py` (Create) & `usecases/odkn/python/tests/test_conformance.py` (Modify)
*   **Type / Scope:** Unit, security, and integration tests.
*   **Proposed Changes:**
    *   Test `walk_concepts()` and `attestation.py:verify_bundle_fs()` strict OKF §3.1/§11.2 exclusion of all `**/index.md` & `**/log.md` (plus opt-in `allow_typed_subdir_index=True`) and `validate_bundle_fs()` catching IPI in root and subdirectory `index.md`/`log.md`.
    *   Test all 3 built-in `ContractSchemaAdapter`s (`frictionless` including `.schema.json` suffix stripping, `odcs` v2/v3, `openapi` 3.x with array types & `format`), `x-odkn.contracts[]`/`x-odkn.metadata[]` deduplication, `ContractParseError` on YAML alias expansion, JSON Pointer & `<resource>/<field>` `resolve_fragment()`, custom adapter registration, and `render_schema_markdown()` `x-odkn.relations[]` + IPI/backtick/nested-`<!--`/pipe sanitization.
    *   Test `odkn schema-index` (`--stdout`, table-only splice preserving human prose & `###` subsections, `--check` pass/fail, exit `2` on `.tar.gz`) and MCP `get_schema_markdown` (TLP high-water-mark metadata aggregation across target + linked `Variable`s, `read_verified_asset` fail-closed tampering check, anti-oracle `-32000`, zero-contract empty table, 32 KiB row-boundary truncation).
    *   Test `crosswalk.py` (`presupuesto_longitudinal` passes with 0 findings; rejects `1:N` partial-overlap `weight` sum != 1.0, partial missing `weight`, `1:1` `source_code` overlap, `(source_code, target_code)` overlap, bad cardinality/nullability, ragged CSV rows, cap overflow, inverted dates, bad `rule_ref` traversal/IPI, CSV formula `-1+HYPERLINK(...)` warning `ODKN-W015`, missing `Variable` column `ODKN-E013`).
    *   Test `odkn profile` (clean-git `HEAD` vs dirty-tree/non-git 64-hex SHA-256 fallback excluding dotdirs, streaming CSV `row_count`/`byte_size`/single-date `observed_temporal`/multi-date omission, 16 KiB progressive shedding, zero PII strings, `--strict` on skipped non-CSV, `BundleVerifier` round-trip with 0 `ODKN-W014`, exit `2` on `.tar.gz`) and `python3 -m odkn validate --strict`.
    *   Update `test_presupuesto_longitudinal_sample_bundle_valid()` in `test_conformance.py` to assert `validate_bundle_dir(sample_dir, ValidationOptions(check_crosswalk=True)) == []` and `len(results) == 6` on `verifier.verify_all()` (the 6 concept files in `presupuesto_longitudinal` after excluding `variables/index.md`).

### Verification Plan

*   **Unit & Conformance Tests:** `cd usecases/odkn/python && PYTHONPATH=src pytest -v` (all 53 baseline tests + new v0.4.1 suite pass, 0 failed).
*   **Static Analysis & Linting:** `cd usecases/odkn/python && ruff check src tests` (0 errors).
*   **CLI Entrypoint & Strict Smoke Check:**
    *   `cd usecases/odkn/python && PYTHONPATH=src python3 -m odkn validate ../samples/presupuesto_longitudinal --strict --check-crosswalk --json` (stdout `[]`, exit 0).
    *   `cd usecases/odkn/python && PYTHONPATH=src python3 -m odkn check-crosswalk ../samples/presupuesto_longitudinal --strict --json` (stdout `[]`, exit 0).
    *   `cd usecases/odkn/python && PYTHONPATH=src python3 -m odkn schema-index ../samples/presupuesto_longitudinal --stdout` (valid Markdown table, exit 0).
    *   `cd usecases/odkn/python && PYTHONPATH=src python3 -m odkn profile <TMP_COPY_OF_PRESUPUESTO_LONGITUDINAL> --now 2026-12-05T00:00:00Z --json` (writes `.odkn/drift/*.json` + `_run.json`, exit 0).
*   **Optional External Catalog Smoke Check:** `cd usecases/odkn/python && PYTHONPATH=src python3 -m odkn validate <EXTERNAL_CATALOG_BUNDLE_DIR> --strict --check-crosswalk` confirming 0 errors and 0 warnings.
