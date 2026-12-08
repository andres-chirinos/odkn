# ODKN Static Catalog Compiler and Consumer Contract

*   **Author:** andreschirinos
*   **Status:** Proposed
*   **Date:** 2026-12-07

---

## Overview

This document specifies an offline static catalog compiler inside the `odkn` Python package (`usecases/odkn/python/`, targeting PyPI release `odkn-py-v0.6.0`) and its versioned file contract (`catalog_format_version: "1.0.0"`) for downstream static site generators (SSGs) such as Astro.

The system is organized into two decoupled stages across separate repositories:

*   **Stage A (`open-knowledge-format-1` — `odkn` Python compiler, in scope here):** Validates and verifies one or more Open Data Knowledge Network (ODKN) bundles offline and writes a deterministic static export directory (`-o <dir>`).
*   **Stage B (downstream static web consumer, such as `catalogo-datamesh`, out of scope for code here):** Installs `odkn` from PyPI during its build, reads Stage A's versioned export directory, compiles the exported newline-delimited JSON (`.ndjson`) tables into Apache Parquet, builds static search indexes, and renders browser views.

An ODKN bundle is a directory or `.tar.gz`/`.zip` archive layered over the Open Knowledge Format (OKF v0.3) across three layers:

*   **Layer 1 (Normative Semantic Intent):** Markdown concepts with YAML frontmatter (including the `x-odkn` extension block), tabular or API contracts (Frictionless DataPackage, Open Data Contract Standard [ODCS], JSON Schema, OpenAPI), and reserved navigation indexes (`index.md`, `log.md`, `variables/index.md`).
*   **Layer 2 (Access Descriptors):** `.odkn/access/<concept_id>.access.json` files declaring how resources or services are reached.
*   **Layer 3 (Governance Hints & Operational Evidence):** Non-authoritative `.odkn/policy/<concept_id>.policy.json` files (`authoritative: false`) declaring access-tier hints (`L0` open, `L1` login expected, `L2` custodian approval expected, `L3` regulated/audited access) and client guardrails (`has_personal_data`), alongside optional Dead Simple Signing Envelope (DSSE) Ed25519 signatures (`.odkn/attestations/concepts/<concept_id>.sig.json`, `index.sig.json`, `snapshot.sig.json`) and offline drift profiles (`.odkn/drift/<concept_id>.json`, `_run.json`).

### Proposed Approach

Extend `odkn` with an `odkn catalog export` CLI subcommand and a matching `ODKNClient.export_catalog(...)` SDK method keeping pure-Python, zero-socket execution and the existing four runtime dependencies (`pyyaml`, `jsonschema`, `cryptography`, `click`). In a single verified pass per bundle, `odkn`:

1.  Validates and verifies every input bundle fail-closed (aborting on structural/cryptographic errors, unreadable concepts, degraded `concept`/`access`/`policy` layers, or Indirect Prompt Injection [IPI] hits).
2.  Projects only concepts that pass `--min-trust` (`discovery | production | regulated`) and `--max-tlp` (defaulting strictly to `TLP:CLEAR` under FIRST Traffic Light Protocol 2.0), scrubbing eight reference surfaces so public output is indistinguishable from a bundle where restricted concepts never existed.
3.  Samples up to 50 local verified CSV rows via a single-pass hashing stream (`<= 256 KiB` preview read cap) when `access_tier_hint` is not `L2`/`L3` and Layer 3 `has_personal_data` is not `true`, and writes a deterministic export directory containing:
    *   **`catalog_manifest.json`** (`catalog_format_version: "1.0.0"`, self-validated against Draft 2020-12 `odkn-catalog-export.schema.json`).
    *   **Tier 1 Flat Index Tables (`tables/*.ndjson`, optional `--emit-csv`):** First-normal-form (1NF) scalar tables of bundles, concepts, graph edges, and contract variables with explicit column types in `catalog_manifest.json.table_schemas`.
    *   **Tier 2 Size-Bounded Detail & Preview Packs (`packs/*.json`):** Deterministic bundle-scoped sequential packs (`512 KiB` target, `<= 8 MiB` hard cap) storing scrubbed Markdown prose, distributions, `.odkn/drift/` profiles, vendor `x-*` metadata extensions, generic fenced code blocks, inline dataset variable/crosswalk/rule summaries, and typed local previews.
    *   **Semantic and AI Agent Discovery Files (`discovery/*`):** W3C Data Catalog Vocabulary (DCAT v3) `catalog.jsonld`, RFC 8615 `.well-known/odkn.json`, and `llms.txt` / `llms-full.txt` filtered strictly to concepts with `allow_external_llm_context == true`, automatically segmented per bundle above `12 MiB`.

*   **Impact:** Downstream static portals such as `catalogo-datamesh` replace bespoke TypeScript OKF/YAML parsing and validation code with `odkn` from PyPI, inheriting verified contract extraction, TLP filtering, and semantic discovery emitters without dual-runtime maintenance.
*   **Resource Cost & Release Target:** Zero added runtime dependencies in `pyproject.toml`, zero runtime servers, and incremental delivery targeting PyPI release `odkn-py-v0.6.0`.

---

## The Problem

Publishing an ODKN bundle on the web currently encounters four structural gaps:

1.  **Missing Static Catalog Compiler and Cross-Runtime Parser Drift:**
    *   `odkn` provides CLI, Python SDK, and Model Context Protocol (MCP) stdio surfaces for terminal and agent workflows, whereas `src/reference_agent/viewer/generator.py` is a single-file Markdown link-graph visualizer that omits Frictionless/ODCS/OpenAPI contracts, longitudinal crosswalk tables, `.odkn/drift/` profiles, TLP labels, and DSSE signature metadata.
    *   Earlier downstream portal prototypes (such as `catalogo-datamesh`) re-implemented OKF frontmatter parsing, Compact URI (CURIE) expansion, contract parsing, and linting in TypeScript alongside the Astro UI. Maintaining parallel Python and TypeScript OKF implementations creates specification drift—the same failure mode that Architecture Decision Record (ADR) D9 resolved inside this repository by consolidating on a single Python reference SDK.

2.  **Static Hosting Exposes Existence Oracles and `BundleVerifier` Discovery Gaps:**
    *   Unlike `MCPServer` (which hides unauthorized concepts at runtime behind uniform JSON-RPC `-32000` errors), static websites expose every compiled file publicly.
    *   Today, `BundleVerifier.can_serve_concept()` permits corrupted `.policy.json` files in `discovery` mode when a concept is not flagged `restricted`, ignores degraded `.access.json` layers (`degraded_layers["access"]`), ignores unreadable `.md` files (`has_unreadable_concepts`), emits IPI detections (`ODKN-W006`, `ODKN-W014`) as warnings rather than errors, and does not scan contract descriptions, vendor `x-*` extensions, `.access.json`/`.policy.json` strings, or active CSV previews for IPI.
    *   Filtering rows out of `catalog_nodes` alone still leaks restricted (`> --max-tlp`, e.g., `>= TLP:GREEN` or `L2`/`L3` at default `TLP:CLEAR`, and `>= TLP:AMBER` or untagged `L2`/`L3` at `TLP:GREEN`) concept existence, paths, or counts across eight static surfaces: `snapshot.sig.json` (lists every bundle path in plaintext), `.odkn/drift/_run.json` (`concepts_checked` global count), unfiltered `index.md` / `variables/index.md` files, graph edges, frontmatter path/relation arrays, Markdown prose links, `Variable` contract bindings, and `rule_ref` pointers.
    *   Under FIRST TLP 2.0 and `ODKN-E012`, `TLP:GREEN` restricts sharing to a defined community and sets `allow_external_llm_context: false`. Exporting `TLP:GREEN` by default or writing `TLP:GREEN` entries into `llms.txt` exposes community-restricted metadata to public crawlers and external Large Language Models (LLMs).

3.  **Static Host Ceilings and Cryptographic Trust-Washing:**
    *   Static hosts enforce hard upload bounds (Cloudflare Pages rejects files above `25 MiB` and deployments above `20,000` files; GitHub Pages caps artifacts at `100 MiB` and lacks `Cross-Origin-Opener-Policy` / `Cross-Origin-Embedder-Policy` headers for multi-threaded WebAssembly). Unbounded monolithic discovery files or per-concept sidecars breach these limits at federated scale.
    *   Static HTML cannot prove content integrity against a compromised static host without serving unmodified signed source bytes. Showing generic green `"DSSE Verified"` badges conflates build-time checks by a site operator with client-side verification, conflates third-party `curator` wrapper signatures with official `custodian` endorsement, and stays online after `snapshot_valid_end` (anti-rollback signature expiration) passes.

4.  **Non-Conformant Subdirectory `index.md` Layouts in Downstream Repositories:**
    *   OKF v0.3 (`SPEC.md` §3.1, §8, §11.2) reserves every `index.md` and `log.md` as an untyped navigation file (`E004`). Legacy downstream repositories (such as `catalogo-datamesh`'s `nodes/<slug>/index.md`) must migrate those files to OKF-conformant filenames (e.g., `nodes/<slug>/dataset.md`) before compilation rather than introducing non-conformant forks into `odkn`.

---

## Goals

1.  **Offline, Zero-Extra-Dependency Static Catalog Export:** Provide `odkn catalog export <bundle>... -o <dir>` and `ODKNClient.export_catalog(...)` accepting `1..N` OKF v0.3-conformant bundles (directories, `.tar.gz`, or `.zip`), running offline with zero network sockets, zero mutation of input bundles, and zero additions to `pyproject.toml` runtime dependencies.
2.  **Single-Pass Fail-Closed Verification & Anti-Oracle Equivalence:**
    *   Execute one `verify_bundle_workflow` pass wrapped in `OverlayBundle` per bundle (driven by a single resolved clock `--now` / `$SOURCE_DATE_EPOCH` / UTC), failing closed (`exit = 1`, zero partial output via two-phase staged directory swap) on any `Severity.ERROR` finding (`ODKN-E001`–`ODKN-E013`), unreadable concept, non-empty `degraded_layers` (`concept`, `access`, or `policy`), upward prose link to `> --max-tlp`, or IPI hit across Markdown, contracts, `x-*` extensions, `.access.json`/`.policy.json`, drift, and sampled CSV preview rows.
    *   Default `--max-tlp` strictly to `TLP:CLEAR` (requiring `--max-tlp TLP:GREEN --acknowledge-static-exposure` for community intranet/Dataspace exports; rejecting `>= TLP:AMBER` with `exit = 2`), scrub all eight reference surfaces, and verify via Hypothesis property tests (across both `TLP:CLEAR` and `TLP:GREEN` with `root.tlp_ceiling in {None, TLP:CLEAR, TLP:GREEN, TLP:AMBER}`) that exporting an unsigned (or re-signed pruned) mixed bundle produces byte-identical files to exporting the admitted-only bundle.
3.  **Deterministic Versioned Wire & Discovery Contract (`catalog_format_version: "1.0.0"`):**
    *   Publish and self-validate output against Draft 2020-12 `odkn-catalog-export.schema.json` (mirrored in `usecases/odkn/schema/` and `src/odkn/_schemas/`).
    *   Emit 1NF scalar `tables/*.ndjson` (plus optional `--emit-csv` with `is_formula_cell` restricted to `utf8` columns), deterministic bundle-scoped size-bounded packs (`packs/docs-<bundle_slug>-<nnn>.json`, `packs/previews-<bundle_slug>-<nnn>.json`, target `512 KiB`, hard cap `<= 8 MiB`), and segmented `discovery/` files (`catalog.jsonld`, `.well-known/odkn.json`, `llms.txt`, `llms-full.txt` filtered strictly to `allow_external_llm_context == true`, auto-segmented above `12 MiB`).
4.  **Honest Provenance Without Client-Side Trust-Washing:** Export explicit build-time **Who / What / When** provenance (`trust_tier`, `crypto_tier`, `crypto_verified`, `origin_verified`, `primary_signer_role`, `primary_signer_subject`, `generated_at`, `snapshot_valid_end`) so downstream UIs distinguish `curator` vs. `custodian` signatures and direct visitors to offline `odkn verify` CLI commands for real cryptographic verification.
5.  **Preserve All Repository Mechanical Fitness Gates:** Keep `domain/` and `application/` pure standard library with `>= 95%` branch coverage (`>= 90%` overall), zero Ruff errors, updated `test_architecture.py` / `test_legacy_shims.py` export manifests (`88 -> 93` root exports, `12` `StrEnum`s unchanged, `15` legacy shims / `164` shim symbols unchanged), regenerated `API_REFERENCE.md` (`scripts/generate_reference.py --check`), and passing `scripts/release.py verify-dist` audits (`11` bundled schemas).

---

## Non-Goals

*   **No Node.js, Astro, or Browser Frontend Code in `open-knowledge-format-1`:** Static website UIs live in downstream repositories (such as `catalogo-datamesh`); this repository defines only the Python compiler and its JSON Schema wire contract.
*   **No Non-Conformant `--allow-typed-subdir-index` Mode in `odkn`:** `odkn` upholds `SPEC.md` §3.1/§8/§11.2 (`index.md` is never a concept). Downstream repositories using `nodes/<slug>/index.md` migrate those files to OKF-conformant names (e.g., `nodes/<slug>/dataset.md`) before invoking `odkn catalog export`.
*   **No `packs/attestations-*.json` Raw Envelope Shards in v1:** Browser-side WebCrypto verification requires serving unmodified signed Markdown bytes and is deferred from v1; cryptographic verification uses offline `odkn verify`.
*   **No `pyarrow` or `duckdb` Python Dependencies:** `odkn` emits typed 1NF `.ndjson` tables (`tables/*.ndjson`) plus `table_schemas`; downstream builds compile `.parquet` from `.ndjson`.
*   **No Network Fetching (`--fetch-remote-samples`) in v1:** `odkn` opens zero sockets during export; remote-only distributions export contract schemas, `.odkn/drift/` profiles (when present), and coverage metadata.
*   **No UI-Specific Taxonomies or Country Rules in Core `odkn`:** `odkn` exports normative `odkn_category` (5 values), raw `okf_type`, existing ODKN Layer 2/3 Dataspace metadata, and standard W3C DCAT-AP 3 `access_rights` (`PUBLIC | RESTRICTED | NON_PUBLIC`, adding zero `StrEnum`s), while preserving `x-*` vendor maps generically without Bolivia-specific rules or frontend facet enums in `domain/models.py`.

---

## Open Questions

None.

---

## Critical User Journeys (CUJs)

### CUJ 1: Offline Compilation of OKF-Conformant Multi-Bundle Catalogs

*   **Given:** One or more OKF v0.3-conformant bundles (e.g., `usecases/odkn/samples/lapaz_movilidad` and `usecases/odkn/samples/presupuesto_longitudinal`, or a migrated `catalogo-datamesh` bundle using `nodes/<slug>/dataset.md`) running in an offline CI runner with `odkn` installed.
*   **When:** The pipeline executes `odkn catalog export <bundle_a> <bundle_b> --no-default-trust-config --now 2026-12-07T00:00:00Z -o .catalog-build/`.
*   **Then:** `odkn` validates and verifies each bundle in one pass with zero network calls, exits `0`, and swaps `.catalog-build/` containing `catalog_manifest.json` (`catalog_format_version: "1.0.0"`), 1NF `tables/*.ndjson`, size-bounded `packs/docs-*.json` and `packs/previews-*.json` (preserving `x-*` extensions, generic fenced code blocks, and inline dataset variable/crosswalk/rule summaries), and `discovery/{catalog.jsonld,.well-known/odkn.json,llms.txt,llms-full.txt}`. Running the identical command into a second directory produces byte-identical files.

### CUJ 2: Anti-Oracle Pruning and Fail-Closed Integrity on Mixed or Tampered Bundles

*   **Given:** A valid mixed bundle (`x-odkn.tlp_ceiling: TLP:AMBER`) containing three `TLP:CLEAR` datasets, one `TLP:GREEN` community concept, and one `TLP:AMBER` internal dataset (`datasets/internal_audit.md`), where no `TLP:CLEAR` concept links to restricted items.
*   **When:**
    1.  An operator runs `odkn catalog export ./bundle -o ./out --audit-report ./audit.json` (default `--max-tlp TLP:CLEAR`).
    2.  Someone corrupts `.odkn/policy/datasets/internal_audit.policy.json`, injects an IPI payload into a contract description, or adds an upward Markdown link to `datasets/internal_audit.md` inside a `TLP:CLEAR` concept body, and re-runs `odkn catalog export`.
*   **Then:**
    1.  Run (1) exits `0`; `./out` contains only the three `TLP:CLEAR` concepts (omitting `snapshot.sig.json` and global `_run.json` counts, matching the byte output of exporting a bundle containing only those three `TLP:CLEAR` concepts), while `./audit.json` outside `./out` records `exported_concepts: 3, omitted_tlp: 2`.
    2.  Run (2) aborts with `exit = 1`, prints structured error diagnostics to `stderr`, and leaves the prior `./out` directory intact.

### CUJ 3: Community Dataspace / Intranet Export (`TLP:GREEN`, `L2`/`L3` Metadata-Only, External-LLM Suppression)

*   **Given:** A bundle containing `TLP:CLEAR` (`L0`/`L1`) concepts, a `TLP:GREEN` + `L1` community dataset, a `TLP:GREEN` + `L2` Dataspace dataset (`server-sql` / `edc-dsp-2025-1` behind an external PDP, with `allow_external_llm_context: false`), and an untagged `L2` dataset.
*   **When:**
    1.  An operator runs `odkn catalog export ./bundle --max-tlp TLP:GREEN -o ./out` without `--acknowledge-static-exposure`.
    2.  The operator re-runs with `--max-tlp TLP:GREEN --acknowledge-static-exposure -o ./out`.
*   **Then:**
    1.  Run (1) exits `2` explaining that static hosting enforces no runtime authentication and requires `--acknowledge-static-exposure` for `TLP:GREEN`.
    2.  Run (2) exits `0`, exports `TLP:CLEAR` and explicitly tagged `TLP:GREEN` concepts (omitting the untagged `L2` dataset fail-closed as `TLP:AMBER`), emits `access_tier_hint: "L2"`, `access_rights: "NON_PUBLIC"` (and EU `dct:accessRights` URI in `catalog.jsonld`), `access_kinds_pipe: "server-sql"`, and `auth_schemes_pipe: "edc-dsp-2025-1"` on the `TLP:GREEN` + `L2` row with **zero** local preview in `packs/previews-*.json`, sets `exported_tlp_ceiling: "TLP:GREEN"` in `catalog_manifest.json` (signaling downstream consumers to emit `noindex, noai`), sets `allow_external_llm_context: false` on every `TLP:GREEN` row, and excludes every `TLP:GREEN` concept from `discovery/llms.txt` and `discovery/llms-full.txt`.

### CUJ 4: Downstream Static Portal Consumption of `catalog_format_version: "1.0.0"`

*   **Given:** An export directory produced by CUJ 1 and a downstream static portal build (such as `catalogo-datamesh`).
*   **When:** The downstream build checks `catalog_manifest.json.catalog_format_version` (`major == 1`), compiles `tables/*.ndjson` using `catalog_manifest.json.table_schemas` into typed Parquet, publishes `discovery/*`, and renders concept pages from `packs/docs-*.json` and `packs/previews-*.json`.
*   **Then:** Every exported file in the Stage A artifact stays strictly `<= 12 MiB` (preserving headroom under static host `25 MiB` per-file caps), UI facets map cleanly from `odkn_category` + `okf_type`, Dataset detail pages surface inline variable dictionaries and crosswalk split warnings, and provenance panels display explicit build-time **Who / What / When** attribution (`primary_signer_role`, `primary_signer_subject`, `generated_at`, `snapshot_valid_end`) alongside copyable offline `odkn verify` CLI commands.

---

## Technical Plan (Architecture)

### 1. System Topology and Hexagonal Placement

Stage A lives in `usecases/odkn/python/src/odkn/` and obeys the four-layer hexagonal import rules enforced by `tests/unit/test_architecture.py`. Stage B consumers read only the versioned directory emitted at `-o <dir>`.

```mermaid
flowchart LR
  subgraph StageA["Stage A: odkn Python Package (open-knowledge-format-1)"]
    Bundles["1..N OKF v0.3 Bundles\n(dir, .tar.gz, .zip)"] --> P1["Phase 1: Single-Pass\nverify_bundle + OverlayBundle\n+ validate_bundle (Fail-Closed)"]
    P1 --> P2["Phase 2: Closed-World\nTLP & Trust Projection\n(8-Surface Anti-Oracle Scrub)"]
    P2 --> MemPrev["Single-Pass Hashing CSV Preview\n(<=256 KiB / <=50 rows,\nx-* extensions, fenced code blocks)"]
    MemPrev --> StageSwap["Two-Phase Staged Directory\nSwap & Rollback"]
    P2 -. "stderr / out-of-tree\n--audit-report" .-> Audit["Operator Audit Counts\n(Never inside -o dir)"]
  end

  subgraph Contract["Exported Wire Contract (-o dir, v1.0.0)"]
    StageSwap --> Manifest["catalog_manifest.json\n(table_schemas, packs, discovery)"]
    StageSwap --> Tier1["tables/*.ndjson\n(+ optional --emit-csv)"]
    StageSwap --> Tier2["packs/{docs,previews}-<slug>-<nnn>.json\n(Size-Bounded <=8 MiB Packs)"]
    StageSwap --> Disc["discovery/\n(catalog.jsonld, .well-known/odkn.json,\nllms.txt, llms-full.txt; <=12 MiB)"]
  end

  subgraph StageB["Stage B: Downstream Static Consumer (e.g., catalogo-datamesh)"]
    Manifest --> Consumer["Version Check (major==1)\n+ Parquet Build + Static UI"]
    Tier1 --> Consumer
    Tier2 --> Consumer
    Disc --> Consumer
  end
```

*   **`domain/` (`catalog_rules.py`, `models.py`, `ports.py`, `memory_bundle.py`):** Pure standard-library models (`CATALOG_FORMAT_VERSION`, `CatalogExportOptions`, `CatalogExportReport`, `CatalogExportError`, `BoundedStream.full_sha256`, `BundleVerifyResult.concept_attestation_roles`, `VerifiedConceptView.primary_signer_{role,subject}`), optional `compute_full_sha256` flag on `ReadableBundlePort.open_bounded_stream` / `MemoryBundle` / `OverlayBundle`, `normalize_yaml_value`, slug validation, deterministic size-bounded pack builder, fenced Markdown link scrubbing and generic code-block extraction, DCAT v3 / `.well-known/odkn.json` / `llms.txt` formatters, and CSV/NDJSON serialization reusing `domain/crosswalk_rules.py:is_formula_cell` and `is_csv_distribution`. Zero filesystem, `pathlib` runtime, OS, or third-party imports.
*   **`application/` (`catalog_export.py`, `verify_bundle.py`, `bundle_verifier.py`, `schema_index_service.py`):** Pure port-injected `export_catalog_workflow` reading via `ReadableBundlePort` and writing via the existing `AtomicBundleWriterPort` (`domain/ports.py`). Zero new port protocols are added.
*   **`adapters/` (`fs_bundle.py`, `jsonschema_validator.py`):** Single-pass full-file hashing extension on `BundleFS.open_bounded_stream(..., compute_full_sha256=True)`, two-phase staged directory swap helper (`stage_and_replace_export_dir`), and bundled `odkn-catalog-export.schema.json` loader.
*   **`_wiring.py` & `entrypoints/` (`cli.py`, `client.py`):** Composition root `export_catalog_dirs(...)`, `ODKNClient.export_catalog(...)`, and `odkn catalog export` Click subcommand.

### 2. Public CLI and Python SDK Surface

#### CLI Command: `odkn catalog export`

```text
odkn catalog export <BUNDLE>... -o/--output <DIR>
    [--bundle-slug <SLUG>]...
    [--min-trust discovery|production|regulated]   # default: discovery (MinTrustProfile)
    [--max-tlp TLP:CLEAR|TLP:GREEN]                # default: TLP:CLEAR
    [--acknowledge-static-exposure]                # required when --max-tlp TLP:GREEN
    [--trust-config <YAML_PATH>]                   # operator NodeTrustConfig YAML
    [--no-default-trust-config]                    # ignore ~/.config/odkn/trust_providers.yaml
    [--state-dir <DIR_PATH>]                       # anti-rollback snapshot generation state store
    [--max-preview-rows <INT>]                     # default: 50, range: 0..200 (0 disables previews)
    [--emit-csv]                                   # also emit Tier 1 tables/*.csv alongside *.ndjson
    [--now <RFC3339_UTC>]                          # fallback: $SOURCE_DATE_EPOCH, then current UTC
    [--allow-empty]                                # exit 0 if 0 concepts are admitted
    [--audit-report <JSON_PATH>]                   # out-of-tree operator counts JSON (never inside -o)
    [--json]                                       # emit structured report/error JSON to stdout
```

*   **Clock Resolution (`resolved_now`):** Single resolver in `_wiring.py` (`resolve_export_clock(now_arg, env)`): explicit `now` / `--now` (RFC 3339 UTC via `Timestamp.parse(..., allow_naive_utc=False)`) -> `SOURCE_DATE_EPOCH` integer seconds UTC (invalid non-integer raises `ValueError` / CLI `exit = 2`) -> `datetime.now(UTC)`. `resolved_now` drives **both** Phase 1 verification/staleness clocks (`expires_at`, `is_stale`) and output timestamps (`generated_at`).
*   **Trust & Anti-Rollback State Flags:** `--trust-config` loads operator `NodeTrustConfig` YAML (`load_node_trust_config`); `--no-default-trust-config` disables loading `~/.config/odkn/trust_providers.yaml` (`allow_default_paths=False`) for deterministic CI; `--state-dir` supplies the `FileLockSnapshotStateStore` directory (updated once per bundle during the single Phase 1 `verify_bundle_workflow` pass to enforce `SIG_ROLLBACK_DETECTED`).
*   **Exit Codes & `--json` Output:**
    *   `0`: Export succeeded and self-validated against `odkn-catalog-export.schema.json`. With `--json`, writes `CatalogExportReport.to_dict()` to `stdout`.
    *   `1`: Fail-closed abort (bundle errors, unreadable concepts, degraded `concept`/`access`/`policy` layers, IPI hit, upward TLP reference, or 0 admitted concepts without `--allow-empty`). Prints human diagnostics to `stderr`, or with `--json`, writes `{"ok": false, "error": "<msg>", "findings": [...]}` to `stdout`.
    *   `2`: Invalid CLI arguments or boundary violations (`--max-tlp` outside `{TLP:CLEAR, TLP:GREEN}`, `--max-tlp TLP:GREEN` without `--acknowledge-static-exposure`, `--max-preview-rows` outside `0..200`, malformed `--now` / `$SOURCE_DATE_EPOCH`, `--bundle-slug` count mismatch or duplicate slug, `-o <DIR>` resolving to `/`, a symlink, equal to / inside / an **ancestor** of any input `<BUNDLE>`, or `--audit-report` resolving inside `-o <DIR>`).

#### Python SDK Entrypoints

`ODKNClient.__init__` already accepts `min_trust`, `node_config`, `providers`, `state_dir`, and `allow_default_paths`; `ODKNClient.export_catalog(...)` inherits all five session settings (with optional `min_trust` override):

```python
client.export_catalog(
    bundles: str | Path | ReadableBundlePort | Sequence[str | Path | ReadableBundlePort],
    output_dir: str | Path,
    *,
    bundle_slugs: Sequence[str] | None = None,
    min_trust: str | None = None,
    max_tlp: str = "TLP:CLEAR",
    acknowledge_static_exposure: bool = False,
    max_preview_rows: int = 50,
    emit_csv: bool = False,
    allow_empty: bool = False,
    audit_report_path: str | Path | None = None,
    now: datetime | None = None,
) -> CatalogExportReport
```

*   **Wired Helper Signature (`_wiring.export_catalog_dirs`, re-exported from `odkn`):** Accepts `bundles`, `output_dir`, `*, bundle_slugs=None, min_trust="discovery", max_tlp="TLP:CLEAR", acknowledge_static_exposure=False, max_preview_rows=50, emit_csv=False, allow_empty=False, node_config=None, providers=None, state_dir=None, allow_default_paths=True, audit_report_path=None, now=None -> CatalogExportReport`.
*   **`bundle_slug` Derivation Rule:** Distinct from canonical `bundle_id` returned by `extract_bundle_id_workflow` (used for anti-rollback state). Explicit `bundle_slugs` must match `^[a-z0-9][a-z0-9_-]{0,62}$` and be unique. Otherwise, derive per bundle from: (1) last colon-separated segment of `index.md` `x-odkn.did`, (2) last non-empty path segment of `x-odkn.base_uri`, or (3) directory/archive filename stem (stripping `.tar.gz`, `.tgz`, `.zip`). Unnamed in-memory `ReadableBundlePort` inputs lacking `did`, `base_uri`, and explicit `bundle_slug` raise `ValueError` (`exit = 2`), as do slug collisions across input bundles.

### 3. Single-Pass Fail-Closed Verification and 8-Surface Anti-Oracle Projection

#### Phase 1: Single-Pass Full-Bundle Integrity Gate (Pre-Filter)

For each input bundle, run cryptographic verification **once** and reuse its verified control-plane bytes in memory (zero double verification, zero TOCTOU window between validation and export):

1.  Execute `verify_bundle_workflow(bundle, VerifyOptions(node_config=..., min_trust=..., now=resolved_now), provider_lookup=provider_lookup, state_store=state_store)` once to obtain `BundleVerifyResult` (`vres`).
2.  Construct `overlay = OverlayBundle(vres.file_bytes, bundle, rejected_paths=vres.oversize_paths)` and execute `validate_bundle_workflow(overlay, ValidationOptions(min_trust=..., check_crosswalk=True), parse_document_fn=..., fm_schema=..., access_schema=..., policy_schema=..., manifest_schema=..., contract_registry=contract_registry, parse_contract_fn=parse_contract_fn)` alongside `BundleVerifierCore` initialized from the already-computed `vres` (via an explicit `precomputed_verify_result: BundleVerifyResult | None = None` injection parameter on `BundleVerifierCore.__init__`).
3.  Abort immediately (`CatalogExportError`, CLI `exit = 1`, zero files committed) if any bundle exhibits:
    *   Any `Finding` with `severity == "error"` (`ODKN-E001`–`ODKN-E013`);
    *   `vres.has_unreadable_concepts == True` or `verifier.bundle_fail_closed_reason != ""` (`INDEX_SIG_INVALID`, `SNAPSHOT_INVALID`, `INDEX_INVALID`);
    *   Any concept across `verifier.list_all_entries()` whose `degraded_layers` dictionary is non-empty (`concept`, `access`, or `policy` corruption/tampering fails closed even when `min_trust == "discovery"`);
    *   Any `Finding` with `subcode in {"IPI_DETECTED", "DRIFT_IPI_REJECTED", "CROSSWALK_IPI_DETECTED", "DEPRECATED_RAW_IPI"}`;
    *   Any `scan_ipi()` hit on raw `.access.json` / `.policy.json` string leaves, top-level `x-*` vendor extension string leaves, or extracted `ContractField.(field, description)` strings.

#### Phase 2: Monotonic Admission & 8-Surface Anti-Oracle Scrub

1.  **Effective TLP & Dataspace Tier Admission Predicate:**
    *   Compute `export_tlp` with untagged `L2`/`L3` failing closed **before** inheriting `root x-odkn.tlp_ceiling`:
        1.  If explicit `TLP:*` tags exist on the concept (`valid_tlps`): `max(valid_tlps, key=tlp_rank)`.
        2.  Else if `access_tier_hint in ("L2", "L3")`: `max((c for c in (root_tlp_ceiling, "TLP:AMBER") if c), key=tlp_rank)` (always `>= TLP:AMBER`, even when `root_tlp_ceiling == "TLP:GREEN"` or unset; note `root_tlp_ceiling == "TLP:CLEAR"` + untagged `L2`/`L3` already aborts Phase 1 with `ODKN-E012`).
        3.  Else if `root_tlp_ceiling` is set: `root_tlp_ceiling`.
        4.  Else: `"TLP:CLEAR"` (`rank = 1`).
    *   A concept is **TLP-restricted** (`exceeds_tlp`) if `tlp_rank(export_tlp) > tlp_rank(max_tlp)` or `export_tlp == "TLP:RED"`. Under `--max-tlp TLP:CLEAR`, `L2`/`L3` concepts are never admitted (`TLP:CLEAR` + `L2`/`L3` fails Phase 1 `ODKN-E012`; untagged `L2`/`L3` evaluates to `>= TLP:AMBER`; `TLP:GREEN` + `L2`/`L3` exceeds `TLP:CLEAR`). Under `--max-tlp TLP:GREEN --acknowledge-static-exposure`, explicitly tagged `TLP:GREEN` + `L2`/`L3` concepts (permitted by `ODKN-E012`) are admitted for **metadata-only Dataspace discovery** (zero local CSV previews, `observed_profile = null`, stripped direct download URLs/hashes, `allow_external_llm_context == False`, data served solely behind the declared external PEP/PDP).
    *   A non-TLP-restricted concept is **Trust-omitted** (`below_min_trust`) if `not verifier.verify_concept(cid).ok`. Unconditionally calling `verifier.verify_concept(cid).ok` validates Layer 1 (`can_serve_concept`), Layer 2 (`.access.json`, including `bundle_verifier.py`'s fail-closed rejection of v0.4 writable `data-service` [`read_only: false`] in `discovery` mode), and Layer 3 (`.policy.json` under `production`/`regulated` even when `.access.json` is absent). Because Phase 1 already guarantees zero degraded layers, `verifier.bundle_restricted`, `verifier.has_restricted_concepts`, and `item.restricted` are ignored during admission.
    *   A concept is **Admitted** iff `not exceeds_tlp and not below_min_trust`.
2.  **Admitted Verified Asset Closure (Reusing `asset_reader`):**
    *   Build `admitted_assets: dict[str, str]` per bundle as the union of `item.verified_hashes` across all Admitted concepts, plus SHA-256 hashes of nested external Frictionless Table Schema files referenced inside admitted `datapackage.{json,yaml}` contracts (loaded once via `overlay.read_verified_blob`).
    *   Pass a hash-verifying `asset_reader(rel_path) -> bytes` closure backed by `admitted_assets` directly to existing `extract_concept_contract_fields_workflow`, `resolve_variable_binding_workflow`, and `synthesize_concept_schema_markdown_workflow` (zero signature changes on `extract_concept_contract_fields_workflow`). This resolves `Variable` `frontmatter["resource"]` pointers (which are absent from a `Variable` concept's own `verified_hashes`) while failing closed with `ODKN-E011` (`TLP_UPWARD_REFERENCE`) if an Admitted `Variable.resource` targets a contract owned exclusively by a `> max_tlp` concept.
3.  **Eight-Surface Anti-Oracle Scrub:**
    *   **Surface 1 — Bundle & Concept Envelopes:** Never copy `snapshot.sig.json`, `index.sig.json`, or raw `.sig.json` envelopes into `-o <dir>`; extract scalar provenance fields (`primary_signer_role`, `primary_signer_subject`, `snapshot_valid_end`) during Phase 1 verification only.
    *   **Surface 2 — Global Drift Heartbeat:** Discard `.odkn/drift/_run.json` `concepts_checked`, `drifted_count`, and `error_count`; recompute all counts in `bundle_summaries` solely over Admitted concepts, retaining only `run_at` and `git_main_sha` when present.
    *   **Surface 3 — Navigation Files & Bundle Ceiling:** Derive `bundle_summaries.exported_tlp_ceiling` strictly from Admitted concepts (`max((c.export_tlp for c in admitted_in_bundle), key=tlp_rank, default="TLP:CLEAR")`), and derive top-level `catalog_manifest.json.exported_tlp_ceiling` (and `.well-known/odkn.json.exported_tlp_ceiling`) as `max((b.exported_tlp_ceiling for b in bundle_summaries), key=tlp_rank, default="TLP:CLEAR")` (neither leaking omitted `TLP:AMBER` ceilings nor under-reporting `TLP:GREEN` concepts when root `tlp_ceiling` is unset). Synthesize `catalog_manifest.json.bundles[].overview_markdown` from root `index.md` body by stripping Markdown list items (`- [...]` / `* [...]`) targeting any omitted local `.md` path; fail closed (`ODKN-E011` `TLP_UPWARD_REFERENCE`) if non-TOC prose in root `index.md` links to a `> max_tlp` local path. Never copy raw `variables/index.md`.
    *   **Surface 4 — `catalog_edges`:** Resolve local paths and CURIEs/IRIs matching any exported bundle's `x-odkn.base_uri`. Fail closed (`ODKN-E011` `TLP_UPWARD_REFERENCE`) if an Admitted concept emits an edge targeting a `> max_tlp` concept in the same or sibling input bundle; drop edges targeting `< min_trust`-omitted concepts.
    *   **Surface 5 — Frontmatter Path & Reference Fields:** Filter `x-odkn.{relations,lineage,in_series,metadata,contracts,distributions}`, `sources[]`, `superseded_by`, and OKF §6.2 path fields (`resource`, `computation`, `executor.resource`, `attester.resource`) against Admitted concepts/assets (failing closed with `ODKN-E011` `TLP_UPWARD_REFERENCE` on `> max_tlp` targets; dropping `< min_trust` targets).
    *   **Surface 6 — Markdown Body Links & Embeds:** Parse links outside fenced code blocks (`_FENCE_RE`): inline `[label](href "title")`, reference-style `[label][id]` + `[id]: href`, images `![alt](href)`, and HTML `<a href=...>` / `<img src=...>`. Strip `#fragment` before path resolution. Out-of-bundle escaping relative paths (such as `../../METHODOLOGY.md` in `samples/presupuesto_longitudinal/index.md` where `resolve_bundle_path` raises `ValueError`) and `http(s)://` URLs are treated as external non-bundle links without failing. If a bundle-local path resolves to a `> max_tlp` concept or restricted asset, **fail closed (`exit = 1`, `ODKN-E011` `TLP_UPWARD_REFERENCE`)**. If it resolves to a `<= max_tlp` concept omitted solely by `--min-trust`, rewrite the link/embed to plain `label`/`alt` text (removing reference definition lines for omitted targets).
    *   **Surface 7 — `catalog_variables` & Synthesized Schema Tables:** Pass only `admitted_entries` as `servable_entries` to `synthesize_concept_schema_markdown_workflow`, together with a two-argument `relation_filter(var_rel_path, relation_str)` callback that resolves relative targets against each `Variable` concept's path, raises `CatalogExportError` (`ODKN-E011`) on `> max_tlp` targets, and returns `False` to drop `--min-trust`-omitted links from `VariableBinding.relations`.
    *   **Surface 8 — Crosswalk Preview & Drift `rule_ref`:** Fail closed (`ODKN-E011` `TLP_UPWARD_REFERENCE`) if `observed_profile.checks[].rule_ref` or a sampled Crosswalk row `rule_ref` targets a `> max_tlp` `Rule` concept; set `rule_ref = null` when targeting a `--min-trust`-omitted `Rule`.
4.  **Empty-Catalog Guard & Out-of-Tree Diagnostics:**
    *   If `exported_concepts == 0` and `not allow_empty`, abort with `exit = 1` and print per-reason counts to `stderr`.
    *   When `--allow-empty` is passed and `0` concepts are admitted, emit valid empty artifacts: `catalog_manifest.json` (`bundles: [...]`, empty `packs`), 0-byte `tables/*.ndjson` (header-only `tables/*.csv` if `--emit-csv`), empty `"dcat:dataset": []` and `"dcat:service": []` in `discovery/catalog.jsonld`, valid `.well-known/odkn.json`, and header-only `llms.txt` / `llms-full.txt`.
    *   Write operator drop counts (`exported_concepts`, `omitted_tlp`, `omitted_min_trust`, `metadata_only_restricted_tier_concepts`, `pii_warnings`, `previews_omitted_personal_data`) strictly to `CatalogExportReport`, `stderr` / `--json`, and optional out-of-tree `--audit-report <JSON_PATH>` — never inside `-o <DIR>`.

### 4. Local Previews, Provenance Extraction, and Deterministic Derivation Rules

1.  **Single-Pass Hashing CSV Preview Extraction (`<= 256 KiB` Read Cap, Zero Bundle Mutation):**
    *   For each Admitted concept when `max_preview_rows > 0`, locate the first local CSV distribution (`domain/crosswalk_rules.py:is_csv_distribution`) present in `admitted_assets`.
    *   **Dataspace Tier & Personal-Data Gates:** Never emit a preview entry when `access_tier_hint in ("L2", "L3")` (metadata-only Dataspace discovery; does not increment `previews_omitted_personal_data`). On eligible (`L0`, `L1`, or unset) concepts, if Layer 3 `.policy.json` sets `client_guardrails.has_personal_data == True`, omit the preview entry from `packs/previews-*.json` (emitting no public suppression reason) and increment `previews_omitted_personal_data` in `CatalogExportReport` / `--audit-report` / `stderr`.
    *   Otherwise, open the distribution once via `overlay.open_bounded_stream(rel_path, max_bytes=256 * 1024, compute_full_sha256=True)`. The adapter buffers at most `256 KiB` for CSV header + `max_preview_rows` parsing and drains any remaining bytes on the same open file descriptor in `64 KiB` chunks into `hashlib.sha256()`, populating `BoundedStream.full_sha256` before closing. Abort fail-closed (`exit = 1`) if `BoundedStream.full_sha256 != admitted_assets[rel_path]`.
    *   **IPI & PII Checks:**
        *   Run `scan_ipi()` on headers and every sampled cell -> **fail closed (`exit = 1`)** if detected.
        *   Reconstruct a newline-delimited header+rows buffer (`"\n".join(...)`) and run `scan_pii()` (so `SENSITIVE_COLS` header detection in `domain/security.py:65–70` executes properly). On active `TLP:CLEAR`/`TLP:GREEN` datasets, log any `scan_pii()` match strictly as an operator warning in `stderr` / `--audit-report` (preventing false-positive build breaks on public government contact emails or numeric budget codes, while `ODKN-E006` continues failing closed in Phase 1 on `status: deprecated` datasets).
    *   **Observed Profiles & Layer 2/3 Sanitization:** Project existing sanitized `.odkn/drift/<concept_id>.json` `observed_profile` directly into Tier 2 `docs` packs on `L0`/`L1`/unset concepts without re-running full-file CSV profiling inside `catalog export` (users run `odkn profile` beforehand when full-file drift profiles are desired). On `L2`/`L3` concepts, suppress `observed_profile` (`null`) and disable drift fallback for `temporal_*` / `bbox_*` so data-level row counts and distributions behind the PEP/PDP never leak into static metadata packs. Always apply allowlist sanitization (`domain/catalog_rules.py:sanitize_doc_layers`) to `docItem.governance_hint` (stripping `client_guardrails.has_personal_data` and unexported local `odrl_policy_ref.path` at all TLP levels to guarantee zero public PII beacons), `docItem.access_descriptor` (stripping `cli-sandbox` execution internals `argv_template`, `binary_id`, `container_image_digest` on `L2`/`L3`), and `L2`/`L3` `distributions[]` (stripping local `path`, direct download `ref` URLs, `sha256`, and `etag`, retaining only descriptive metadata `title`, `format`, `media_type`, `license`, `description`).
2.  **Deterministic Derivation Rules (Zero Ambiguity):**
    *   **`summary` (max 280 chars):** Use `frontmatter["description"]` if non-empty string; else strip Markdown headings/fenced blocks/markup from the first non-empty paragraph of `body`; normalize whitespace and truncate to `280` chars (appending `"..."` when truncated).
    *   **`primary_signer_role` & `primary_signer_subject`:** Extracted during Phase 1 (`verify_bundle.py`) from verified concept `.sig.json` envelopes into `BundleVerifyResult.concept_attestation_roles[concept_id][(provider_id, subject_id)]` and projected onto `VerifiedConceptView` for attributions with `trusted_by_node == True` (falling back to any `status == "valid"` attribution in `discovery` mode). Normalize verified `predicate["attestation_role"]` into `"custodian" | "curator" | "observer" | null` (`""` maps to `null`), breaking ties deterministically by `("custodian" > "curator" > "observer" > null, entity_type priority institution > individual > automation, sorted subject_id)`.
    *   **`temporal_start`, `temporal_end`, `bbox_*`:** Prefer frontmatter `x-odkn.coverage.{temporal,spatial_bbox}`; fall back to `.odkn/drift/` `observed_profile.{observed_temporal,observed_bbox}` on `L0`/`L1`/unset concepts only (never on `L2`/`L3`).
    *   **`catalog_edges.edge_id`:** `sha256_hex(f"{source_node_key}\0{edge_kind}\0{predicate}\0{target_node_key or target_iri or ''}".encode("utf-8"))[:24]`. Frontmatter `sources[]` entries emit `edge_kind = "source"` (`predicate = "dct:source"`).
    *   **`catalog_variables.variable_row_key`:** `sha256_hex(f"{bundle_slug}\0{owner_concept_id}\0{contract_path}\0{resource_name}\0{field_name}".encode("utf-8"))[:24]` (collision-free across shared contracts and colons in field names). `title` comes from the bound `Variable` concept's `frontmatter["title"]` (`""` if unbound); `contract_standard` comes from the matching `x-odkn.{contracts,metadata}[].standard` (fallback `adapter.name`).
    *   **Vendor Extensions & Generic Fenced Code Blocks:** Preserve top-level `x-*` frontmatter keys (excluding `x-odkn`) normalized via `domain/catalog_rules.py:normalize_yaml_value` under `doc["extensions"]`. Extract all fenced code blocks with an info string (`sql`, `ojs`, `python`, `r`, etc.) into `doc["code_blocks"] = [{"lang": "<lowercase_lang>", "ordinal": i, "code": "..."}]`.
    *   **Inline Dataset Context (Monotonic TLP Guard):** On every `odkn_category == "data"` concept doc entry, pre-join `inline_variables[]`, `inline_crosswalk_warnings[]` (Admitted `Crosswalk` concepts linked to any `Classification` referenced by the dataset or its variables), and `inline_rules[]` strictly for joined concepts satisfying `tlp_rank(joined.export_tlp) <= tlp_rank(owner.export_tlp)` (preventing `TLP:GREEN` `Variable`/`Crosswalk`/`Rule` metadata from leaking into a `TLP:CLEAR` `Dataset` or `llms-full.txt`). Defensively compute `allow_external_llm_context = (export_tlp == "TLP:CLEAR") and (access_tier_hint not in ("L2", "L3")) and bool(item.allow_external_llm_context)`.
    *   **Dataspace Taxonomy & DCAT-AP 3 `access_rights`:** Normalize `access_tier_hint = (raw_tier or "").strip() or None`. Derive `access_rights` deterministically via `derive_access_rights(effective_tlp, access_tier_hint, access_kinds=())`: return `"NON_PUBLIC"` when `access_tier_hint in ("L2", "L3")` or `tlp_rank(effective_tlp) >= tlp_rank("TLP:AMBER")`; return `"PUBLIC"` when `effective_tlp == "TLP:CLEAR"`, `access_tier_hint in (None, "L0")`, and `access_kinds` contains neither `"server-sql"` nor `"cli-sandbox"`; else return `"RESTRICTED"` (`TLP:CLEAR` + `L1`, `TLP:CLEAR` + policy-less `server-sql`/`cli-sandbox`, or `TLP:GREEN` + `L0`/`L1`/`None`). Derive `access_kinds_pipe` as sorted unique `|`-delimited `resources[].access_kind` values from Layer 2 `.access.json` (`""` if absent; handles v0.3 `tabular-descriptor | server-sql | api-stream | cli-sandbox` and v0.4 `data-service`), `auth_schemes_pipe` as sorted unique `|`-delimited `enforcement.auth_schemes[]` values from Layer 3 `.policy.json` **excluding literal `"none"`** (so non-empty `auth_schemes_pipe` unambiguously indicates required authentication; raw `enforcement.auth_schemes` remains in sanitized `docItem.governance_hint`), and `has_odrl_policy` as `isinstance(odrl, dict) and bool(odrl.get("path"))`.

### 5. Exported Wire Contract (`odkn-catalog-export.schema.json`, `catalog_format_version: "1.0.0"`)

All outputs use UTF-8 without BOM, `\n` LF line endings, `json.dumps(..., sort_keys=True, ensure_ascii=False)`, and timestamps pinned to `resolved_now`.

```text
<output_dir>/
├── catalog_manifest.json
├── tables/
│   ├── bundle_summaries.ndjson       (+ .csv only when --emit-csv)
│   ├── catalog_nodes.ndjson          (+ .csv only when --emit-csv)
│   ├── catalog_edges.ndjson          (+ .csv only when --emit-csv)
│   └── catalog_variables.ndjson      (+ .csv only when --emit-csv)
├── packs/
│   ├── docs-<bundle_slug>-000.json     ... (size-bounded: 512 KiB target, <=8 MiB hard cap)
│   └── previews-<bundle_slug>-000.json ... (emitted only when previews exist)
└── discovery/
    ├── catalog.jsonld                (inline <=12 MiB; else root dcat:catalog linking bundles/<slug>/catalog.jsonld)
    ├── llms.txt                      (allow_external_llm_context == true only)
    ├── llms-full.txt                 (inline <=12 MiB; else index linking bundles/<slug>/llms-full.txt)
    └── .well-known/
        └── odkn.json
```

#### `catalog_manifest.json` Schema (`$defs.catalogManifest`)

```json
{
  "catalog_format_version": "1.0.0",
  "okf_schema_version": "0.3",
  "odkn_version": "0.6.0",
  "generated_at": "2026-12-07T00:00:00Z",
  "max_tlp": "TLP:CLEAR",
  "exported_tlp_ceiling": "TLP:CLEAR",
  "min_trust": "discovery",
  "bundles": [
    {
      "bundle_slug": "presupuesto_longitudinal",
      "bundle_id": "https://example.org/presupuesto",
      "title": "Presupuesto Longitudinal",
      "overview_markdown": "",
      "concept_count": 6,
      "snapshot_valid_end": null
    }
  ],
  "table_schemas": {
    "bundle_summaries": [{"name": "bundle_slug", "type": "utf8", "nullable": false}],
    "catalog_nodes": [{"name": "node_key", "type": "utf8", "nullable": false}],
    "catalog_edges": [{"name": "edge_id", "type": "utf8", "nullable": false}],
    "catalog_variables": [{"name": "variable_row_key", "type": "utf8", "nullable": false}]
  },
  "tables": {
    "bundle_summaries": {"ndjson": "tables/bundle_summaries.ndjson", "csv": null, "sha256": "...", "csv_sha256": null, "rows": 1}
  },
  "packs": {
    "docs": [{"path": "packs/docs-presupuesto_longitudinal-000.json", "bundle_slug": "presupuesto_longitudinal", "sha256": "...", "bytes": 12400, "count": 6}],
    "previews": [{"path": "packs/previews-presupuesto_longitudinal-000.json", "bundle_slug": "presupuesto_longitudinal", "sha256": "...", "bytes": 3200, "count": 2}]
  },
  "discovery": {
    "catalog_jsonld": {"path": "discovery/catalog.jsonld", "sha256": "...", "segmented": false, "segments": []},
    "well_known_odkn": {"path": "discovery/.well-known/odkn.json", "sha256": "..."},
    "llms_txt": {"path": "discovery/llms.txt", "sha256": "..."},
    "llms_full_txt": {"path": "discovery/llms-full.txt", "sha256": "...", "segmented": false, "segments": []}
  }
}
```

*   `bundles[].overview_markdown` holds the scrubbed root `index.md` overview (`utf8` string, `""` if empty).
*   `tables.<name>.sha256` is the SHA-256 digest of the `.ndjson` file; `tables.<name>.csv_sha256` is the `.csv` SHA-256 digest when `--emit-csv` is set, else `null`.
*   Each element of `discovery.{catalog_jsonld,llms_full_txt}.segments` (when `segmented == true`) has exact shape `{"bundle_slug": "<slug>", "path": "discovery/bundles/<slug>/...", "sha256": "<64-hex>", "bytes": <int>}`.

#### Tier 1 Strict 1NF Table Schemas (`tables/*.ndjson`, optional `--emit-csv`)

When `--emit-csv` is passed, `domain/crosswalk_rules.py:is_formula_cell` prepends `'` strictly to `utf8` columns (never mutating `int64`/`float64` numeric columns such as negative `bbox_*` coordinates).

**`bundle_summaries`**

| Column | Type | Nullable | Notes |
| :--- | :--- | :--- | :--- |
| `bundle_slug` | `utf8` | No | Primary key (PK), normalized slug `^[a-z0-9][a-z0-9_-]{0,62}$` |
| `bundle_id` | `utf8` | No | Canonical DID / `base_uri` / slug from `extract_bundle_id_workflow` |
| `title` | `utf8` | No | Root `index.md` title |
| `description` | `utf8` | No | Root `index.md` description |
| `okf_version` | `utf8` | No | `"0.3"` |
| `did` | `utf8` | Yes | Root `x-odkn.did` |
| `base_uri` | `utf8` | Yes | Root `x-odkn.base_uri` |
| `exported_tlp_ceiling` | `utf8` | No | `max(c.export_tlp)` across Admitted concepts in this bundle (`"TLP:CLEAR"` if empty) |
| `min_trust_applied` | `utf8` | No | `discovery \| production \| regulated` |
| `concept_count` | `int64` | No | Count of Admitted concepts in this bundle |
| `variable_count` | `int64` | No | Count of `catalog_variables` rows in this bundle |
| `edge_count` | `int64` | No | Count of `catalog_edges` rows originating in this bundle |
| `snapshot_valid_end` | `utf8` | Yes | RFC 3339 UTC expiry from verified `snapshot.sig.json` (`null` if unsigned) |
| `last_drift_run_at` | `utf8` | Yes | `run_at` from `.odkn/drift/_run.json` |
| `git_main_sha` | `utf8` | Yes | `git_main_sha` from `.odkn/drift/_run.json` |

**`catalog_nodes`**

| Column | Type | Nullable | Notes |
| :--- | :--- | :--- | :--- |
| `node_key` | `utf8` | No | PK `<bundle_slug>:<concept_id>` |
| `bundle_slug` | `utf8` | No | Foreign key to `bundle_summaries.bundle_slug` |
| `concept_id` | `utf8` | No | Bundle-relative concept identifier |
| `rel_path` | `utf8` | No | Source Markdown relative path (`<concept_id>.md`) |
| `title` | `utf8` | No | Frontmatter `title` (fallback `concept_id`) |
| `summary` | `utf8` | No | Plain text `<= 280` chars (from `description` or first body paragraph) |
| `okf_type` | `utf8` | No | Raw OKF frontmatter `type` string (preserves localized types) |
| `odkn_category` | `utf8` | No | Normative 5-value category (`generic \| data \| service \| metric \| computation`) |
| `status` | `utf8` | No | OKF `status` (`active`, `deprecated`, etc.) |
| `effective_tlp` | `utf8` | No | Resolved export TLP (`TLP:CLEAR` or `TLP:GREEN`) |
| `access_rights` | `utf8` | No | DCAT-AP 3 / EU Authority token (`PUBLIC \| RESTRICTED \| NON_PUBLIC`) |
| `access_tier_hint` | `utf8` | Yes | Layer 3 Dataspace tier (`L0 \| L1 \| L2 \| L3`, `null` if unset; `L2`/`L3` only under `--max-tlp TLP:GREEN`) |
| `access_kinds_pipe` | `utf8` | No | Sorted `\|`-delimited Layer 2 `resources[].access_kind` (`""` if none) |
| `auth_schemes_pipe` | `utf8` | No | Sorted `\|`-delimited Layer 3 `enforcement.auth_schemes[]` excluding `"none"` (`""` if none) |
| `has_odrl_policy` | `bool` | No | `true` iff Layer 3 `.policy.json` declares `odrl_policy_ref` |
| `allow_external_llm_context` | `bool` | No | `true` only when `effective_tlp == "TLP:CLEAR"`, `access_tier_hint not in ("L2", "L3")`, and policy permits (or is absent) |
| `trust_tier` | `utf8` | No | `unverified \| machine-confirmed \| human-reviewed` |
| `crypto_tier` | `utf8` | No | `unsigned \| automation-signed \| human-signed \| institution-signed` |
| `crypto_verified` | `bool` | No | Verified concept signature under active trust profile |
| `origin_verified` | `bool` | No | Verified publisher origin proof |
| `primary_signer_role` | `utf8` | Yes | `"custodian" \| "curator" \| "observer" \| null` |
| `primary_signer_subject` | `utf8` | Yes | Signer subject identifier (`null` if unsigned) |
| `is_stale` | `bool` | No | Evaluated against `resolved_now` |
| `drift_status` | `utf8` | No | `unknown \| ok \| drifted \| network_error \| skipped_deprecated` |
| `primary_media_type` | `utf8` | Yes | First distribution `media_type` (`null` if none) |
| `temporal_start` | `utf8` | Yes | RFC 3339 / ISO date (frontmatter, fallback drift) |
| `temporal_end` | `utf8` | Yes | RFC 3339 / ISO date (frontmatter, fallback drift) |
| `periodicity` | `utf8` | Yes | ISO 8601 duration (`accrual_periodicity`) |
| `bbox_west` | `float64` | Yes | WGS84 west longitude |
| `bbox_south` | `float64` | Yes | WGS84 south latitude |
| `bbox_east` | `float64` | Yes | WGS84 east longitude |
| `bbox_north` | `float64` | Yes | WGS84 north latitude |
| `tags_pipe` | `utf8` | No | Sorted `\|`-delimited non-TLP tags |
| `doc_pack` | `utf8` | No | Relative path to Tier 2 doc pack (`packs/docs-<slug>-<nnn>.json`) |
| `preview_pack` | `utf8` | Yes | Relative path to Tier 2 preview pack (`null` if no preview) |

**`catalog_edges`**

| Column | Type | Nullable | Notes |
| :--- | :--- | :--- | :--- |
| `edge_id` | `utf8` | No | PK, 24-hex SHA-256 of `(source_node_key, edge_kind, predicate, target)` |
| `bundle_slug` | `utf8` | No | Source bundle slug |
| `source_node_key` | `utf8` | No | FK to `catalog_nodes.node_key` |
| `edge_kind` | `utf8` | No | `relation \| lineage \| in_series \| variable_binding \| rule_ref \| markdown_link \| source \| superseded_by` |
| `predicate` | `utf8` | No | Relation/lineage/SKOS/PROV/DCT predicate |
| `target_kind` | `utf8` | No | `internal \| sibling_bundle \| external_iri` |
| `target_node_key` | `utf8` | Yes | Resolved target PK when `internal` or `sibling_bundle` |
| `target_iri` | `utf8` | Yes | Expanded IRI when `external_iri` |
| `target_label` | `utf8` | Yes | Optional link or relation label |

**`catalog_variables`**

| Column | Type | Nullable | Notes |
| :--- | :--- | :--- | :--- |
| `variable_row_key` | `utf8` | No | PK, 24-hex SHA-256 of `(bundle_slug, owner_concept_id, contract_path, resource_name, field_name)` |
| `bundle_slug` | `utf8` | No | Owner bundle slug |
| `owner_node_key` | `utf8` | No | FK to `catalog_nodes.node_key` |
| `owner_concept_id` | `utf8` | No | Owner concept identifier |
| `contract_path` | `utf8` | No | Bundle-relative contract file path |
| `contract_standard` | `utf8` | No | Declared `standard` or adapter name (`frictionless`, `odcs`, `openapi`) |
| `resource_name` | `utf8` | No | Table/resource name inside contract (`""` if single-table) |
| `field_name` | `utf8` | No | `ContractField.field` |
| `field_type` | `utf8` | No | `ContractField.raw_type` |
| `required` | `bool` | No | `ContractField.required` |
| `title` | `utf8` | No | Bound `Variable` concept `frontmatter["title"]` (`""` if unbound) |
| `description` | `utf8` | No | `ContractField.description` (`<= 160` chars) |
| `variable_node_key` | `utf8` | Yes | Bound `Variable` concept `node_key` (`null` if unbound) |
| `classification_node_key` | `utf8` | Yes | Linked `Classification` concept `node_key` (`null` if none) |
| `effective_tlp` | `utf8` | No | `SecurityClassification.join` of owner and bound `Variable` |

#### Tier 2 Size-Bounded Pack Schemas (`packs/*.json`)

Admitted concepts are sorted by `(bundle_slug, concept_id)` and packed sequentially into `packs/docs-<bundle_slug>-<nnn>.json` and `packs/previews-<bundle_slug>-<nnn>.json` (`target = 512 KiB`, `hard_cap = 8 MiB`; if a single concept exceeds `8 MiB` after bounds, fail closed). Each pack file is a JSON object `{"pack_kind": "docs" | "previews", "bundle_slug": "...", "items": {"<node_key>": { ... }}}`:

*   **`docs` item schema (`$defs.docItem`):** `node_key`, `bundle_slug`, `concept_id`, `markdown_body` (scrubbed raw Markdown prose, never pre-rendered HTML), `labels` (normalized locale map), `distributions[]` (scrubbed distribution objects; on `L2`/`L3`, stripped of `path`, `ref`, `sha256`, `etag`), `contracts[]`, `access_descriptor` (allowlist-sanitized Layer 2 JSON or `null`; on `L2`/`L3`, strips `cli-sandbox` `argv_template`/`binary_id`/`container_image_digest`, retaining `endpoint_uri`/`mcp_server_uri` for intranet Dataspace negotiation under `--acknowledge-static-exposure`), `governance_hint` (allowlist-sanitized Layer 3 JSON or `null`: `{schema_version, concept_id, authoritative, access_tier_hint, client_guardrails: {allow_external_llm_context}, enforcement, has_odrl_policy, odrl_policy_sha256}` — **always omitting `has_personal_data` and local `odrl_policy_ref.path`**), `observed_profile` (sanitized `.odkn/drift/` object on `L0`/`L1`/unset, always `null` on `L2`/`L3`), `synthesized_schema_markdown` (GFM string or `""`, monotonic TLP filtered), `extensions` (normalized `x-*` map excluding `x-odkn`), `code_blocks[]` (`{lang, ordinal, code}`), `computation` (`{runtime, parameters}` or `null`), `attributions[]` (verified `AttributionResult.to_dict()` list), `inline_variables[]`, `inline_crosswalk_warnings[]` (`{crosswalk_node_key, title, classification_node_key, non_bijective_cardinalities[], valid_from, valid_to}`), `inline_rules[]` (`{rule_node_key, title}`).
*   **`previews` item schema (`$defs.previewItem`):** Emitted strictly for Admitted concepts with an accessible local CSV distribution where `access_tier_hint not in ("L2", "L3")` and `has_personal_data != True`: `{"node_key": "...", "distribution_path": "...", "sha256": "...", "columns": [{"name": "...", "logical_type": "string|integer|number|boolean|date|datetime"}], "rows": [["..."]], "rows_sampled": 50, "truncated": true}`. All `rows` values are emitted as lossless UTF-8 strings paired with `columns[].logical_type` so `int64` (`> 2^53 - 1`), decimals, and leading-zero codes (`"020101"`) never lose precision in JavaScript consumers.

#### `discovery/` Emitters & `--audit-report` Schema

*   **`discovery/catalog.jsonld`:** Normative W3C DCAT v3 / SEMIC DCAT-AP 3.0.1 JSON-LD with `"@context": {"dcat": "http://www.w3.org/ns/dcat#", "dct": "http://purl.org/dc/terms/", "prov": "http://www.w3.org/ns/prov#"}` (HTTP namespace IRI), `"@type": "dcat:Catalog"`, `"dcat:dataset": [...]` (`@type: "dcat:Dataset"` for Admitted `odkn_category == "data"` concepts), and `"dcat:service": [...]` (`@type: "dcat:DataService"` for Admitted `odkn_category == "service"` concepts). Each entry includes `@id`, `@type`, `dct:identifier`, `dct:title`, `dct:description`, and `"dct:accessRights": {"@id": "http://publications.europa.eu/resource/authority/access-right/<PUBLIC|RESTRICTED|NON_PUBLIC>"}`; `NON_PUBLIC` (`L2`/`L3`) entries omit `dcat:distribution` download URLs. If serialized bytes exceed `12 MiB`, emit per-bundle files at `discovery/bundles/<bundle_slug>/catalog.jsonld` and link them via `dcat:catalog` from root `discovery/catalog.jsonld`.
*   **`discovery/.well-known/odkn.json`:** Aligned with `usecases/odkn/GLOSSARY.md` and ADR D15 (`catalog_format_version`, `okf_schema_version`, `generated_at`, `exported_tlp_ceiling`, `bundles[]`, and relative URLs to `catalog_manifest.json`, `catalog.jsonld`, `llms.txt`, `llms-full.txt`).
*   **`discovery/llms.txt` & `discovery/llms-full.txt`:** `llmstxt.org` Markdown format indexing strictly Admitted concepts with `allow_external_llm_context == True` (never embedding any joined `Variable`/`Crosswalk`/`Rule` with `allow_external_llm_context == False`). If `llms-full.txt` exceeds `12 MiB`, emit `discovery/bundles/<bundle_slug>/llms-full.txt` and link per-bundle files from root `llms-full.txt`.
*   **`--audit-report <JSON_PATH>` (`CatalogExportReport.to_dict()`):** `{"catalog_format_version": "1.0.0", "generated_at": "...", "output_dir": "...", "manifest_sha256": "...", "bundles_processed": 2, "exported_concepts": 15, "omitted_tlp": 2, "omitted_min_trust": 1, "metadata_only_restricted_tier_concepts": 0, "previews_omitted_personal_data": 0, "pii_warnings": []}`.

### 6. Downstream Consumer Wire Invariants (Stage B Reference Boundary)

`catalog_manifest.json` defines the binding wire invariants for any downstream static consumer:

1.  **Version Compatibility Gate:** Consumers must assert `catalog_format_version` major version equals `1` before ingesting tables or packs.
2.  **Schema-Driven Deserialization:** Consumers read `table_schemas` to map Tier 1 `.ndjson` columns to typed Parquet/SQL schemas without type inference, and look up pack filenames from `catalog_nodes.{doc_pack,preview_pack}` rather than computing any hash formula.
3.  **Sensitivity, Dataspace Taxonomy, & Provenance Honors:** Consumers must honor `exported_tlp_ceiling == "TLP:GREEN"` (e.g., emitting `noindex, noai` directives), suppress external-LLM actions when `allow_external_llm_context == false`, render human-facing Dataspace access labels from `access_tier_hint` (`L0`–`L3`), `access_rights` (`PUBLIC | RESTRICTED | NON_PUBLIC`), `access_kinds_pipe`, `auth_schemes_pipe`, and `has_odrl_policy` (avoiding raw `TLP:GREEN` badges that visually invert open vs. restricted semantics; keep `effective_tlp` in technical governance panels), sanitize rendered Markdown HTML and URL schemes, and display build-time provenance (`primary_signer_role`, `primary_signer_subject`, `generated_at`, `snapshot_valid_end`) without claiming client-side signature verification.

*Non-Normative Downstream Integration Notes (`catalogo-datamesh`):* Downstream Astro builds can map `odkn_category` + `okf_type` to portal UI facets in `catalog.config.yaml`, compile `tables/*.ndjson` to Parquet via `hyparquet-writer`, index static HTML with Pagefind, render bounded 1–2 hop neighborhood graphs from `catalog_edges`, and optionally lazy-load compressed single-threaded `duckdb-eh.wasm` chunks (`<= 16 MiB`) alongside copyable offline `odkn verify` commands.

---

## Alternatives Considered

### Alternative A: Threading `--allow-typed-subdir-index` Across Core `odkn` Modules vs. Migrating Downstream Filenames

*   **Pros:** Allows legacy `catalogo-datamesh` bundles (`nodes/<slug>/index.md`) to export without renaming 24 Markdown files and their sidecars.
*   **Cons:** Contradicts normative `SPEC.md` §3.1/§8/§11.2 (`index.md` MUST NOT be treated as a concept, `E004`) and `STANDARDS_PROCESS.md` §2 (OKF v0.3 compatibility), threads a non-standard boolean across 11+ core modules and 8 CLI commands, and creates a silent partial-signing/verification footgun if an operator omits the flag.
*   **Reason for Rejection:** Keeping `odkn` conformant with `SPEC.md` avoids ecosystem fragmentation and cuts 8+ core files from this design; renaming `nodes/<slug>/index.md` to `nodes/<slug>/dataset.md` in `catalogo-datamesh` fixes the root cause cleanly.

### Alternative B: Housing a Node.js / Astro Reference App Inside `open-knowledge-format-1`

*   **Pros:** Keeps Python exporter and web frontend in one repository for atomic wire-format commits.
*   **Cons:** Reintroduces dual-runtime maintenance (Node.js, npm lockfiles, Astro/Vite upgrades, Playwright browsers) into a repository that ADR D9 consolidated onto pure Python, duplicating downstream portal repositories.
*   **Reason for Rejection:** Keeping `open-knowledge-format-1` pure Python (`odkn` on PyPI) preserves ADR D9 single-runtime discipline while letting any downstream frontend consume the versioned JSON Schema contract.

### Alternative C: Shipping the Static Catalog Compiler as a Separate Companion Package

*   **Pros:** Keeps `odkn` package surface smaller for CLI-only verification users.
*   **Cons:** Forces external access to `BundleVerifierCore` internals (`OverlayBundle`, `verified_hashes`, `degraded_layers`, `synthesize_concept_schema_markdown_workflow`), duplicates schema packaging and release workflows, and adds dependency version skew.
*   **Reason for Rejection:** Because the compiler adds zero new runtime dependencies and composes existing pure `application/` workflows directly, shipping `odkn catalog export` inside `odkn` preserves strict hexagonal encapsulation with minimal overhead.

### Alternative D: Exporting Raw `.sig.json` Envelopes (`packs/attestations-*.json`) for Browser WebCrypto Verification

*   **Pros:** Enables a browser-side signature check against a `#trust=<pubkey>` URL fragment.
*   **Cons:** `sign_concept_workflow` signs unmodified `.md` bytes and local `x-odkn` paths; verifying a detached `.sig.json` without serving raw `.md` bytes cannot prove displayed/scrubbed content matches `subject[0].digest.sha256`, while `subject[].name` can leak paths of `--min-trust`-omitted concepts.
*   **Reason for Rejection:** Omitting `packs/attestations-*.json` in v1 eliminates client-side trust-washing and path leakage; build-time provenance plus copyable offline `odkn verify` CLI commands provide accurate verification without duplicating raw Markdown files.

### Alternative E: Fixed 64-Way SHA-256 Prefix Sharding vs. Deterministic Size-Bounded Bundle Packs

*   **Pros:** Allows clients to compute shard filenames by hashing `node_key`.
*   **Cons:** Over-fragments a 55-concept bundle into ~37 tiny files per pack type, mixes unrelated sibling bundles in shared buckets (coupling CDN cache invalidation), and imposes no byte upper bound on wide shards—even though `catalog_nodes` already stores explicit shard paths.
*   **Reason for Rejection:** Bundle-scoped sequential size-bounded packing (`512 KiB` target, `<= 8 MiB` hard cap) keeps small catalogs compact (1–3 files), guarantees static host per-file limits at 5,000 concepts, and preserves bundle cache locality.

### Alternative F: Mandatory `pyarrow` / `duckdb` or Optional `odkn[catalog]` Extra in Python

*   **Pros:** Emits `.parquet` files directly during Stage A without a build-time Node conversion step.
*   **Cons:** Mandatory `pyarrow`/`duckdb` adds compiled native wheels (~80–100 MiB Linux x86_64 wheels) to a 4-dependency SDK; an optional extra causes silent output-shape drift across environments and Parquet v2 codec incompatibilities.
*   **Reason for Rejection:** Pure-stdlib 1NF `.ndjson` + explicit `table_schemas` keeps `pyproject.toml` dependency-free and yields identical `.parquet` builds downstream.

### Alternative G: Opt-In `--fetch-remote-samples` HTTP Sampler Inside `odkn` Python in v1

*   **Pros:** Populates 50-row previews for remote-only `https://` distributions.
*   **Cons:** Breaks `odkn`'s zero-socket offline invariant, introduces CI Server-Side Request Forgery (SSRF) and DNS-rebinding attack surfaces, makes builds time-dependent, and risks redistributing unlicensed or PII-bearing third-party data.
*   **Reason for Rejection:** Preserving zero-network execution keeps `odkn` deterministic and eliminates SSRF and redistribution liability; remote-only distributions publish full schemas and `.odkn/drift/` summaries.

### Alternative H: Defaulting `--max-tlp` to `TLP:GREEN` or Rendering "Access Restricted" Placeholder Cards

*   **Pros:** Exports `TLP:GREEN` concepts with fewer CLI flags or displays full catalog counts including restricted items.
*   **Cons:** `TLP:GREEN` forbids public reposting and external AI ingestion (`ODKN-E012`); placeholder cards and silently unlinked upward TLP prose references leak restricted concept existence and context into public static files.
*   **Reason for Rejection:** Defaulting `--max-tlp` to `TLP:CLEAR`, requiring `--acknowledge-static-exposure` for `TLP:GREEN`, omitting `> --max-tlp` and untagged `L2`/`L3` nodes with zero trace, and failing closed on upward TLP prose links enforce anti-oracle confidentiality.

---

## Risks & Mitigations

*   **Archive RAM & File-Count Ceilings (`open_bundle`):** `open_bundle()` (`adapters/fs_bundle.py`) loads `.tar.gz`/`.zip` archives into memory with hard caps of `50 MiB` and `2,000` files (`METHODOLOGY.md`). *Mitigation:* Document archive caps explicitly; large federated catalogs pass `1..N` directory-backed sibling bundles (each under `2,000` files) rather than a single monolithic archive.
*   **Cross-Bundle Invocation Visibility Boundary:** Upward TLP edge checks across sibling bundles only detect references to restricted concepts present in bundles passed to the same CLI invocation; an unpassed sibling bundle's IRI is classified as `external_iri`. *Mitigation:* Document that federated portals must pass all mutually referencing sibling bundles together in CI.
*   **Accidental Public Hosting of `--max-tlp TLP:GREEN` (`L2`/`L3` Metadata) Builds:** A build compiled with `--max-tlp TLP:GREEN --acknowledge-static-exposure` intentionally includes `TLP:GREEN` + `L2`/`L3` catalog cards (including `pdp_uri`/`endpoint_uri` for intranet Dataspace negotiation). *Mitigation:* Require `--acknowledge-static-exposure`, set `exported_tlp_ceiling: "TLP:GREEN"` across `catalog_manifest.json` and `.well-known/odkn.json`, strip `observed_profile`, `cli-sandbox` execution internals, local distribution paths/URLs/hashes, and previews on `L2`/`L3`, and report exact `metadata_only_restricted_tier_concepts` counts in `--audit-report`.
*   **PII Heuristic False Negatives & False Positives:** `scan_pii()` uses regex/Luhn heuristics (`EMAIL_PII_RE`, `CARD_DIGITS_RE`, `SENSITIVE_COLS`) that cannot guarantee zero false negatives on unstructured personal data and can trigger false positives on public institutional emails or numeric codes. *Mitigation:* Use signed Layer 3 `.policy.json` (`has_personal_data: true`) as the authoritative preview-omission gate (stripping `has_personal_data` from `docItem.governance_hint` so zero public PII beacon is emitted), log active `TLP:CLEAR`/`TLP:GREEN` (`L0`/`L1`/unset) `scan_pii()` matches to `stderr`/`--audit-report` for custodian review, and keep `ODKN-E006` fail-closed on deprecated datasets.
*   **Two-Phase Directory Swap Crash Recovery:** Neither POSIX `rename(2)` nor Windows `os.replace()` atomically replaces an existing non-empty directory. *Mitigation:* `stage_and_replace_export_dir` moves an existing target to a sibling `.odkn-catalog-old-<tok>`, renames the staged directory into place, deletes the backup, and restores the backup on rename failure; a process kill between rename and backup cleanup leaves only a recoverable sibling backup directory without mixing stale and fresh files.
*   **Residual Side Channels in Static Output:** File timestamps and pack sizes reflect only Admitted concepts, but `git_main_sha` from `.odkn/drift/_run.json` identifies a Git commit (which in a single mixed-TLP repo also contains restricted files if the repo itself is public). *Mitigation:* Per ADR D16, keep mixed-TLP source repositories private and publish only the `-o <dir>` export artifact.

---

## Security & Privacy Considerations

Per [`usecases/odkn/STANDARDS_PROCESS.md`](../../usecases/odkn/STANDARDS_PROCESS.md) §4, this design enforces three security and privacy boundaries:

1.  **Threat Model & Trust Boundary:**
    *   *Zero-Socket Offline Compiler:* `odkn catalog export` opens zero network sockets; integration tests enforce a `socket.socket` guard (`tests/integration/conftest.py`).
    *   *Single-Pass Anti-TOCTOU Verification:* Phase 1 executes `verify_bundle_workflow` once per bundle and feeds its in-memory `OverlayBundle` into `validate_bundle_workflow` and export projection. Local CSV previews stream and verify SHA-256 against `admitted_assets` from a single open descriptor (`<= 256 KiB` preview buffer), discarding output on digest mismatch.
    *   *Untrusted Static Host Assumption:* Static hosts and CDNs can modify served HTML/JS. Stage A therefore avoids emitting misleading client-verified badges, outputting explicit build-time provenance metadata and directing security-sensitive consumers to offline `odkn verify` against their local `NodeTrustConfig`.
2.  **Metadata Leakage, Existence Oracles, & Indirect Prompt Injection (IPI):**
    *   *Eight-Surface Anti-Oracle Indistinguishability (`ADR D16`):* Omitting `snapshot.sig.json` and `_run.json` global counts, scrubbing all OKF §6.2 path fields, frontmatter arrays, Markdown inline/reference/image/HTML links, `VariableBinding.relations`, and `rule_ref` pointers—and failing closed (`ODKN-E011` `TLP_UPWARD_REFERENCE`) on any upward reference to `> max_tlp`—ensures public output is byte-identical to a bundle where restricted concepts do not exist.
    *   *Promoted Fail-Closed IPI Gate (`ADR D14`):* Warning-level IPI findings (`ODKN-W006`, `ODKN-W014`, `CROSSWALK_IPI_DETECTED`, `DEPRECATED_RAW_IPI`) plus `scan_ipi()` scans over `.access.json`, `.policy.json`, `x-*` vendor strings, `ContractField.(field, description)`, and sampled CSV preview cells abort export (`exit = 1`).
3.  **External PEP/PDP Boundaries & Privacy (PII, TLP, External LLM Context):**
    *   *No Runtime PEP/PDP on Static Hosts:* Static websites enforce no runtime authorization. `--max-tlp` defaults strictly to `TLP:CLEAR` (admitting only `L0`/`L1`/unset); `--max-tlp TLP:GREEN --acknowledge-static-exposure` (closed intranets/Dataspaces only) also permits metadata-only `TLP:GREEN` + `L2`/`L3` catalog cards (`access_rights: "NON_PUBLIC"`, zero local previews, zero `llms.txt`, actual data served exclusively via the external PEP/PDP); `>= TLP:AMBER` and untagged `L2`/`L3` concepts are always excluded from static exports.
    *   *External LLM Context Guardrail (`ODKN-E012`):* `discovery/llms.txt` and `discovery/llms-full.txt` include strictly concepts with `allow_external_llm_context == True`, excluding every `TLP:GREEN` concept even under `--max-tlp TLP:GREEN`.
    *   *Zero Public PII Beacons:* Concepts declaring `has_personal_data: true` omit preview entries silently in public packs (recording counts only out-of-tree in `--audit-report` / `stderr`).

---

## Non-Functional Requirements

*   **Static Host Ceiling Budgets:** Across federated sibling bundles totaling up to `5,000` concepts:
    *   Tier 1 `tables/*.ndjson` MUST stay `< 2 MiB` gzip-compressed combined.
    *   Each Tier 2 pack file MUST stay `<= 8 MiB` uncompressed (`<= 512 KiB` target).
    *   Each `discovery/` file (`catalog.jsonld`, `llms-full.txt`) MUST stay `<= 12 MiB` uncompressed via automatic per-bundle segmentation.
*   **Memory Bounds:** Local CSV preview reading MUST buffer at most `256 KiB` of row text per distribution (`64 KiB` SHA-256 verification chunks). Directory-backed bundles avoid loading full distributions into RAM; `.tar.gz`/`.zip` archive inputs remain bound by `open_bundle()`'s `50 MiB` / `2,000`-file ceilings.
*   **Determinism & Cross-Platform Reproducibility:** Identical input bundles + `--now <RFC 3339>` (or `SOURCE_DATE_EPOCH`) + `--no-default-trust-config` MUST yield identical SHA-256 digests across Linux, macOS, and Windows (UTF-8, `\n` LF line endings, `sort_keys=True`, deterministic `(bundle_slug, concept_id)` ordering).

---

## Additional Resources

*   OKF v0.3 Specification: [`SPEC.md`](../../SPEC.md)
*   ODKN Architecture & ADRs (D9, D12–D16): [`usecases/odkn/README.md`](../../usecases/odkn/README.md) & [`usecases/odkn/METHODOLOGY.md`](../../usecases/odkn/METHODOLOGY.md)
*   ODKN Domain Glossary & Standards Process: [`usecases/odkn/GLOSSARY.md`](../../usecases/odkn/GLOSSARY.md) & [`usecases/odkn/STANDARDS_PROCESS.md`](../../usecases/odkn/STANDARDS_PROCESS.md)
*   Generated Python CLI/SDK/MCP Reference: [`usecases/odkn/python/API_REFERENCE.md`](../../usecases/odkn/python/API_REFERENCE.md)
*   Existing OKF Single-File HTML Viewer Baseline: [`src/reference_agent/viewer/generator.py`](../../src/reference_agent/viewer/generator.py)

## Future Improvements

*   **Opt-In Export Re-Signing (`--resign-export-key`) & Unscrubbed Client WebCrypto Packs:** Allow CI pipelines holding a public-tier key to mint a fresh `snapshot.sig.json` over pruned exports, or serve unmodified signed `raw_markdown` + `.sig.json` packs for unscrubbed concepts (`content_matches_signed_bytes: true`) so browsers can verify `SHA-256(raw_markdown) == subject[0].digest.sha256` end-to-end.
*   **Companion Pinned-IP Remote Pre-Fetcher:** Separate offline-isolated CLI tool outside core `odkn` with DNS-pinned IP validation, `REDISTRIBUTABLE_SPDX` license gating, and `"unverified-remote"` tagging for populating `.odkn/drift/` before offline builds.

---

## Detailed Implementation Plan

Implementation executes in four CI-passing checkpoints inside `open-knowledge-format-1`, scoped to the 18 work items listed below (excluding the separate optional `scripts/release.py prepare --version 0.6.0` version-bump commit modifying `pyproject.toml`, `domain/models.py`, and `API_REFERENCE.md`). Every checkpoint pairs source changes with its own tests and parity updates so `pytest`, `pytest -m arch`, `ruff check`, and `generate_reference.py --check` pass at every checkpoint:

*   **Checkpoint 1 (Wire Schema, Parity Guards & Pure Domain Layer):** Items 1–7 (including regenerating `API_REFERENCE.md` for the 11th bundled schema), plus domain unit tests (Item 15 partial) and `tests/property/test_prop_catalog_anti_oracle.py` (Item 16). All `11` schema parity checks, `release.py` schema count, `generate_reference.py --check`, and pure-stdlib domain tests pass.
*   **Checkpoint 2 (Application Workflow & Core Unit/Anti-Oracle Coverage):** Items 8–10, plus full workflow unit & Hypothesis anti-oracle tests in `tests/unit/test_catalog_export.py` (Item 15 complete), `generate_reference.py` (`BundleVerifier` method list), and `API_REFERENCE.md` regeneration. `domain/` + `application/` sustain `>= 95%` branch coverage.
*   **Checkpoint 3 (Filesystem Staging Adapter, Composition Root, CLI/SDK Entrypoints & Export Gates):** Items 11–14. Updates `odkn.__all__` (`88 -> 93`), `test_architecture.py` (all 4 lines / 5 `EXPECTED_93_ALL` token occurrences), `test_legacy_shims.py`, `generate_reference.py`, and `API_REFERENCE.md`.
*   **Checkpoint 4 (Integration, Blackbox Suites & Documentation):** Items 17–18. Verifies real filesystem staging/rollback, archive exports, multi-bundle CLI/SDK contracts, and updates `usecases/odkn/python/README.md`.

### Target Files to Create/Modify

#### 1. `usecases/odkn/schema/odkn-catalog-export.schema.json` (Create)

*   **Type / Scope:** Normative Draft 2020-12 JSON Schema (Consumer Projection Extension).
*   **Proposed Changes:** Define strict (`additionalProperties: false`, RE2-safe patterns) `$defs` for `catalogManifest` (`catalog_format_version` `^1\.[0-9]+\.[0-9]+$`, `okf_schema_version: "0.3"`, `odkn_version`, `generated_at`, `max_tlp`, `exported_tlp_ceiling`, `min_trust`, `bundles[]` including `overview_markdown: str`, `table_schemas`, `tables` with `sha256` and `csv_sha256: str | null`, `packs`, `discovery` with `segments[]` items `{bundle_slug, path, sha256, bytes}`), Tier 1 rows (`bundleSummaryRow`, `catalogNodeRow` requiring `access_rights` enum `["PUBLIC", "RESTRICTED", "NON_PUBLIC"]`, `access_tier_hint` `{"type": ["string", "null"], "enum": ["L0", "L1", "L2", "L3", null]}`, `access_kinds_pipe` and `auth_schemes_pipe` pattern `^(?:[a-z0-9][a-z0-9._-]*(?:\|[a-z0-9][a-z0-9._-]*)*)?$`, and `has_odrl_policy: boolean`; `catalogEdgeRow`; `catalogVariableRow`), Tier 2 pack envelopes (`docPack`, `docItem` with strict allowlisted `sanitizedGovernanceHint` forbidding `has_personal_data`/`odrl_policy_ref.path` and `sanitizedAccessDescriptor`, `previewPack`, `previewItem`), and `wellKnownOdkn`.
*   **Rationale:** Machine-verifiable wire contract for Stage A self-validation and Stage B consumers.

#### 2. `usecases/odkn/python/src/odkn/_schemas/odkn-catalog-export.schema.json` (Create)

*   **Type / Scope:** Packaged Wheel/Sdist JSON Schema Mirror.
*   **Proposed Changes:** Byte-identical mirror of `usecases/odkn/schema/odkn-catalog-export.schema.json`.
*   **Rationale:** Bundles the schema inside `odkn` wheels/sdists for offline self-validation.

#### 3. `usecases/odkn/STANDARDS_PROCESS.md` (Modify)

*   **Type / Scope:** Governance & Schema Versioning Documentation.
*   **Proposed Changes:** Register `odkn-catalog-export.schema.json` as a UI-agnostic Consumer Projection Extension governed by `catalog_format_version` SemVer (`1.0.0`) independent of `SCHEMA_VERSION = "0.3"`.
*   **Rationale:** Documents cross-repository compatibility governance.

#### 4. `usecases/odkn/python/src/odkn/adapters/jsonschema_validator.py`, `usecases/odkn/python/scripts/release.py`, `usecases/odkn/python/tests/integration/test_schemas_and_docs_parity.py`, and `usecases/odkn/python/API_REFERENCE.md` (Modify)

*   **Type / Scope:** Schema Loader, Wheel Audit, and Schema/Reference Parity Sync (Checkpoint 1).
*   **Proposed Changes:**
    1.  Add `"odkn-catalog-export"` to `SCHEMA_NAMES` in `jsonschema_validator.py`.
    2.  Update bundled `_schemas/*.schema.json` count from `10` to `11` in `scripts/release.py:audit_built_distributions` and `test_schemas_and_docs_parity.py:test_schemas_in_sync_with_repository`.
    3.  Add schema validation tests in `test_schemas_and_docs_parity.py` verifying valid `catalog_manifest.json` (`load_default_validator("odkn-catalog-export")`), valid/invalid `$defs.catalogNodeRow` instances (`access_tier_hint: null | "L0" | "L2"`, invalid `access_rights`), and `$defs.docItem` rejection of leaked `has_personal_data` in `governance_hint` (`load_def_validator("odkn-catalog-export", ...)`).
    4.  Regenerate `API_REFERENCE.md` via `python3 scripts/generate_reference.py` so Section 5.1 reflects all `11` schemas and `test_generated_api_reference_in_sync_with_live_code` passes in Checkpoint 1.
*   **Rationale:** Keeps Checkpoint 1 CI (`pytest` and `generate_reference.py --check`) green immediately upon introducing the 11th schema.

#### 5. `usecases/odkn/python/src/odkn/domain/models.py`, `usecases/odkn/python/src/odkn/domain/ports.py`, and `usecases/odkn/python/src/odkn/domain/memory_bundle.py` (Modify)

*   **Type / Scope:** Pure Domain Entities, Options, Reports, Errors, & Bounded-Stream Hashing Port (`str`-typed paths only; zero runtime `pathlib`).
*   **Proposed Changes:**
    1.  In `domain/models.py`: define `CATALOG_FORMAT_VERSION = "1.0.0"`.
    2.  Define `CatalogExportError(ValueError)` with `def __init__(self, message: str, findings: tuple[Finding, ...] = ()) -> None` storing `self.findings`.
    3.  Define `@dataclass class CatalogExportOptions`: `min_trust: str = "discovery"`, `max_tlp: str = "TLP:CLEAR"`, `acknowledge_static_exposure: bool = False`, `max_preview_rows: int = 50`, `emit_csv: bool = False`, `allow_empty: bool = False`, `bundle_slugs: tuple[str, ...] = ()`, `now: datetime | None = None`.
    4.  Define `@dataclass(frozen=True, slots=True) class CatalogExportReport`: `catalog_format_version: str`, `generated_at: str`, `output_dir: str`, `manifest_sha256: str`, `bundles_processed: int`, `exported_concepts: int`, `omitted_tlp: int`, `omitted_min_trust: int`, `metadata_only_restricted_tier_concepts: int`, `previews_omitted_personal_data: int`, `pii_warnings: tuple[str, ...] = ()`, plus `.to_dict() -> dict[str, Any]`.
    5.  Extend existing domain dataclasses with backwards-compatible defaults: add `full_sha256: str | None = None` to `BoundedStream`; add `concept_attestation_roles: dict[str, dict[tuple[str, str], str]] = field(default_factory=dict)` to `BundleVerifyResult`; add `primary_signer_role: str | None = None` and `primary_signer_subject: str | None = None` to `VerifiedConceptView` (leaving `AttributionResult.to_dict()` untouched).
    6.  In `domain/ports.py` and `domain/memory_bundle.py`: add optional `compute_full_sha256: bool = False` keyword parameter to `ReadableBundlePort.open_bounded_stream`, `MemoryBundle.open_bounded_stream`, and `OverlayBundle.open_bounded_stream` (computing `full_sha256` across the full source bytes when `True` while preserving `test_protocol_signature_conformance_progressive`).
*   **Rationale:** Defines typed pure-stdlib contracts and single-pass bounded-stream hashing without adding UI-specific `StrEnum`s (`12` `StrEnum`s remain unchanged).

#### 6. `usecases/odkn/python/src/odkn/domain/catalog_rules.py` (Create)

*   **Type / Scope:** Pure Standard-Library Domain Projection, Scrubbing & Discovery Module.
*   **Proposed Changes:** Implement pure functions:
    *   `normalize_yaml_value(val)` (reusable pure YAML date/datetime/dict/list normalizer, avoiding importing private helpers from `application/`);
    *   `validate_bundle_slug` and `derive_bundle_slug(root_frontmatter, source_hint)`;
    *   `extract_summary(frontmatter, body, max_chars=280)`;
    *   `extract_fenced_code_blocks(body)` (extracts language-tagged fenced code blocks into `{lang, ordinal, code}`);
    *   `extract_vendor_extensions(frontmatter)` (`x-*` keys excluding `x-odkn`, normalized);
    *   `scrub_or_check_markdown_links(body, base_rel_path, admitted_md_paths, tlp_omitted_paths, trust_omitted_paths, *, strip_toc_list_items=False)` handling inline, reference-style, image, and HTML `href`/`src` links, `#fragment` stripping, out-of-bundle escaping links (`ValueError` treated as external), fail-closed `ODKN-E011` `TLP_UPWARD_REFERENCE` on `> max_tlp` targets, and plain-text unlinking on `trust_omitted_paths` targets;
    *   `build_edge_id(...)`, `build_variable_row_key(...)`, `pack_items_by_size(items_by_key, bundle_slug, pack_kind, target_bytes=524288, max_bytes=8388608)`;
    *   `serialize_ndjson_rows(rows)` and `serialize_csv_rows(rows, schema_cols)` (reusing `domain/crosswalk_rules.py:is_formula_cell` strictly on `utf8` columns, prepending `'`, `\n` line endings);
    *   `ACCESS_RIGHTS_URIS: dict[str, str]`, `derive_access_rights(effective_tlp: str, access_tier_hint: str | None, access_kinds: Collection[str] = ()) -> str` (normalizing `""` -> `None`; returning `"PUBLIC" | "RESTRICTED" | "NON_PUBLIC"`), `derive_dataspace_facets(access_descriptor: Mapping[str, Any] | None, governance_hint: Mapping[str, Any] | None) -> tuple[str | None, str, str, bool]` returning `(access_tier_hint, access_kinds_pipe, auth_schemes_pipe, has_odrl_policy)` (filtering `"none"` out of `auth_schemes_pipe`), and `sanitize_doc_layers(access_descriptor, governance_hint, distributions, *, is_restricted_tier: bool)` (always stripping `has_personal_data` & `odrl_policy_ref.path`; on `L2`/`L3` also stripping `cli-sandbox` internals and `distributions[]` local `path`/`ref`/`sha256`/`etag`);
    *   `render_catalog_jsonld(...)` (normative `http://www.w3.org/ns/dcat#`, separate `dcat:dataset` / `dcat:service`, EU `dct:accessRights` URI, omitting `dcat:distribution` download URLs on `NON_PUBLIC`), `render_well_known_odkn(...)`, `render_llms_txt(...)`, and `render_llms_full_txt(...)` (with `12 MiB` automatic per-bundle segmentation).
*   **Rationale:** Keeps all pure deterministic projection, link scrubbing, and serialization rules unit- and property-testable in memory.

#### 7. `usecases/odkn/python/src/odkn/domain/__init__.py` & `usecases/odkn/python/src/odkn/domain/README.md` (Modify)

*   **Type / Scope:** Domain Barrel Exports & Layer Documentation.
*   **Proposed Changes:** Export `CATALOG_FORMAT_VERSION`, `CatalogExportError`, `CatalogExportOptions`, and `CatalogExportReport` in `domain/__init__.py` (`__all__`), and list `catalog_rules.py` and the new models in `domain/README.md`.
*   **Rationale:** Exposes domain symbols to `application/`, `_wiring.py`, and root `odkn`.

#### 8. `usecases/odkn/python/src/odkn/application/verify_bundle.py`, `usecases/odkn/python/src/odkn/application/bundle_verifier.py`, and `usecases/odkn/python/src/odkn/application/schema_index_service.py` (Modify)

*   **Type / Scope:** Application Verifier, Provenance Extraction, & Schema Synthesis Hooks (Zero Redundant Ports).
*   **Proposed Changes:**
    1.  In `verify_bundle.py`: when appending a verified concept attribution to `res`, record `res.concept_attestation_roles.setdefault(c.concept_id, {})[(attr.provider_id, attr.subject_id)] = str(predicate.get("attestation_role") or "")` so verified in-toto attestation roles survive verification without re-parsing untrusted `.sig.json` envelopes.
    2.  In `bundle_verifier.py`: accept optional `precomputed_verify_result: BundleVerifyResult | None = None` on `BundleVerifierCore.__init__` (consumed once on initial `reload()` and then cleared so subsequent `reload()` calls re-run `verify_bundle_workflow`); store `self.has_unreadable_concepts: bool = vres.has_unreadable_concepts`; expose public read-only `list_all_entries() -> list[VerifiedConceptView]` and `@property def bundle_fail_closed_reason(self) -> str` (inherited automatically by `BundleVerifier`); reuse existing `self.snapshot_valid_end`; populate `VerifiedConceptView.primary_signer_role` (`"custodian" | "curator" | "observer" | None`) and `primary_signer_subject` from `vres.concept_attestation_roles` per §4.2.
    3.  In `schema_index_service.py`: add optional `relation_filter: Callable[[str, str], bool] | None = None` taking `(var_rel_path, relation_str)` to `synthesize_concept_schema_markdown_workflow` (returning `False` drops `--min-trust`-omitted relations; raising `CatalogExportError` fails closed on `> max_tlp` targets) while reusing the existing `asset_reader: Callable[[str], bytes] | None` parameter across `extract_concept_contract_fields_workflow`, `resolve_variable_binding_workflow`, and `synthesize_concept_schema_markdown_workflow`.
*   **Rationale:** Enables single-pass verification, cryptographic signer-role provenance, and Surface 7 anti-oracle filtering through public application interfaces.

#### 9. `usecases/odkn/python/src/odkn/application/catalog_export.py` (Create)

*   **Type / Scope:** Pure Port-Injected Static Catalog Compiler Workflow.
*   **Proposed Changes:** Implement `export_catalog_workflow`:
    ```python
    def export_catalog_workflow(
        bundles: Sequence[tuple[str, ReadableBundlePort]],  # (source_hint, bundle)
        writer: AtomicBundleWriterPort,
        opts: CatalogExportOptions,
        *,
        output_dir_label: str = "",
        node_config: NodeTrustConfig,
        parse_document_fn: FrontmatterParserFn,
        parse_contract_fn: ContractParserFn,
        fm_schema: SchemaValidatorFn,
        access_schema: SchemaValidatorFn,
        policy_schema: SchemaValidatorFn,
        manifest_schema: SchemaValidatorFn,
        concept_drift_schema: SchemaValidatorFn,
        heartbeat_schema: SchemaValidatorFn,
        observed_profile_schema: SchemaValidatorFn,
        catalog_export_schema: SchemaValidatorFn,
        contract_registry: ContractAdapterRegistry,
        provider_lookup: ProviderLookupPort,
        state_store: SnapshotStateStorePort,
    ) -> CatalogExportReport
    ```
    Clock resolution uses `opts.now` exclusively (zero duplicate `now` argument). Execution stages:
    *   **Phase 1 (Fail-Closed Verification):** Validate `opts`, run `verify_bundle_workflow(bundle, VerifyOptions(node_config=node_config, min_trust=opts.min_trust, now=resolved_now), provider_lookup=provider_lookup, state_store=state_store)` once, wrap `OverlayBundle`, run `validate_bundle_workflow(overlay, ValidationOptions(min_trust=opts.min_trust, check_crosswalk=True), parse_document_fn=parse_document_fn, fm_schema=fm_schema, access_schema=access_schema, policy_schema=policy_schema, manifest_schema=manifest_schema, contract_registry=contract_registry, parse_contract_fn=parse_contract_fn)` plus `BundleVerifierCore(precomputed_verify_result=vres)`, and abort on any error finding, unreadable concept, degraded layer, or `scan_ipi()` hit (including `.access.json`, `.policy.json`, `x-*`, and `ContractField.(field, description)`).
    *   **Phase 2 (Admission & 8-Surface Scrub):** Compute `export_tlp` (untagged `L2`/`L3` failing closed to `>= TLP:AMBER` before inheriting `root_tlp_ceiling`), gate trust unconditionally via `verifier.verify_concept(cid).ok` (ignoring `verifier.bundle_restricted` / `has_restricted_concepts` / `item.restricted`), bind `export_tlp` (never empty `item.effective_tlp`) into `catalog_nodes.effective_tlp` and `SecurityClassification.join` for `catalog_variables.effective_tlp`, wire `derive_dataspace_facets`, `derive_access_rights`, and `sanitize_doc_layers`, enforce monotonic TLP bounds (`tlp_rank(joined) <= tlp_rank(owner)`) on reverse joins, compute `exported_tlp_ceiling` strictly over Admitted concepts, construct `admitted_assets` and `tlp_omitted_assets` (`asset_reader` closure), guard `resolve_variable_binding_workflow` (`ODKN-E011` on `tlp_omitted_assets`, skip when absent from `admitted_assets`), and scrub all 8 surfaces.
    *   **Previews & Inline Rollups:** Skip local previews and set `observed_profile = null` (disabling drift fallback for `temporal_*`/`bbox_*`) on `access_tier_hint in ("L2", "L3")` (incrementing `metadata_only_restricted_tier_concepts`, not `previews_omitted_personal_data`); skip previews on `has_personal_data: true` (incrementing `previews_omitted_personal_data`). On remaining eligible concepts, extract local CSV previews via `overlay.open_bounded_stream(rel_path, max_bytes=256 * 1024, compute_full_sha256=True)` verifying `BoundedStream.full_sha256 == admitted_assets[rel_path]`, fail-closed `scan_ipi()`, and warning-only newline-buffered `scan_pii()`. Pre-join monotonic-TLP inline variable/crosswalk/rule rollups on every `odkn_category == "data"` concept doc entry.
    *   **Serialization & Self-Validation:** Write deterministic `tables/*.ndjson` (optional `.csv`), size-bounded `packs/*.json`, segmented `discovery/*`, and self-validated `catalog_manifest.json` via `writer`.
*   **Rationale:** Encapsulates the core compilation workflow in pure stdlib, testable in memory with zero disk or network I/O.

#### 10. `usecases/odkn/python/src/odkn/application/__init__.py` & `usecases/odkn/python/src/odkn/application/README.md` (Modify)

*   **Type / Scope:** Application Barrel Exports & Layer Documentation.
*   **Proposed Changes:** Export `export_catalog_workflow` in `application/__init__.py` (`__all__`) and document `catalog_export.py` in `application/README.md`.
*   **Rationale:** Maintains hexagonal application workflow export parity.

#### 11. `usecases/odkn/python/src/odkn/adapters/fs_bundle.py` & `usecases/odkn/python/src/odkn/adapters/README.md` (Modify)

*   **Type / Scope:** Outbound Staged Directory Swap & Single-Pass Bounded-Stream Hashing Adapter.
*   **Proposed Changes:**
    1.  Extend `BundleFS.open_bounded_stream(rel_path, max_bytes=..., *, compute_full_sha256: bool = False)` to hash the buffered prefix and drain any remaining bytes past `max_bytes` on the same open file descriptor in `64 KiB` chunks into `hashlib.sha256()`, populating `BoundedStream.full_sha256` before closing while holding `<= max_bytes` in RAM.
    2.  Add `stage_and_replace_export_dir(output_dir: str | Path, forbidden_roots: Sequence[Path])` context manager and export it in `fs_bundle.py` (`__all__`):
        *   Reject `output_dir` if it is a symlink, resolves to filesystem root (`/`), equals any `forbidden_root`, is nested **inside** any `forbidden_root`, or is an **ancestor** of any `forbidden_root` (`ValueError`).
        *   Create `output_dir.parent` if missing, create sibling `.odkn-catalog-stage-<token>/`, yield `AtomicFileSystemWriter(stage_dir)`, and on normal exit execute two-phase swap: if `output_dir` exists, rename `output_dir` -> sibling `.odkn-catalog-old-<token>`, `os.replace(stage_dir, output_dir)` (restoring backup on `OSError`), then `shutil.rmtree(old_dir)`; on any exception inside the block, remove `stage_dir` leaving `output_dir` untouched.
    3.  Document `stage_and_replace_export_dir`, `compute_full_sha256`, and `odkn-catalog-export` in `adapters/README.md`.
*   **Rationale:** Guarantees `<= 256 KiB` RAM single-pass SHA-256 verification on `> 256 KiB` local CSVs and prevents partial outputs, stale elevated-TLP shards, POSIX `ENOTEMPTY` failures, and source-bundle deletion.

#### 12. `usecases/odkn/python/src/odkn/_wiring.py` (Modify)

*   **Type / Scope:** Acyclic Composition Root.
*   **Proposed Changes:** Add `resolve_export_clock(now_arg, env)` (`--now` -> `SOURCE_DATE_EPOCH` -> UTC) and `export_catalog_dirs(...)` (exported in `_wiring.py:__all__`), opening `1..N` bundles via `open_bundle`, enforcing `audit_report_path` outside `output_dir`, wiring `stage_and_replace_export_dir`, `odkn-catalog-export` schema validator, `default_contract_registry()`, `load_node_trust_config`, `_ensure_provider_lookup`, and `_ensure_state_store`, and atomically writing the optional out-of-tree audit JSON report.
*   **Rationale:** Keeps `entrypoints/` decoupled from `adapters/`.

#### 13. `usecases/odkn/python/src/odkn/entrypoints/client.py`, `usecases/odkn/python/src/odkn/entrypoints/cli.py`, and `usecases/odkn/python/src/odkn/entrypoints/README.md` (Modify)

*   **Type / Scope:** Python SDK & Click CLI Driving Entrypoints.
*   **Proposed Changes:**
    1.  Add `ODKNClient.export_catalog(...)` in `entrypoints/client.py` inheriting `self.min_trust`, `self.node_config`, `self.providers`, `self.state_dir`, and `self.allow_default_paths`.
    2.  Add `@main.group("catalog")` (`catalog_group`) and `@catalog_group.command("export")` (`catalog_export_cmd`) in `entrypoints/cli.py` implementing all 14 §2 CLI flags (`-o/--output`, `--bundle-slug`, `--min-trust discovery|production|regulated`, `--max-tlp`, `--acknowledge-static-exposure`, `--trust-config`, `--no-default-trust-config`, `--state-dir`, `--max-preview-rows`, `--emit-csv`, `--now`, `--allow-empty`, `--audit-report`, `--json`), resolving `--now` / `$SOURCE_DATE_EPOCH` via `resolve_export_clock` (not `_parse_rfc3339`), catching `CatalogExportError` (`exit = 1`) before `ValueError` (`exit = 2`), and exporting both commands in `entrypoints/cli.py:__all__`. Leave frozen legacy shim `src/odkn/cli.py` untouched.
    3.  Document `odkn catalog export` and `ODKNClient.export_catalog` in `entrypoints/README.md`.
*   **Rationale:** Exposes the static compiler on both SDK and CLI surfaces without breaking legacy shim parity.

#### 14. `usecases/odkn/python/src/odkn/__init__.py`, `usecases/odkn/python/src/odkn/README.md`, `usecases/odkn/python/scripts/generate_reference.py`, `usecases/odkn/python/API_REFERENCE.md`, `usecases/odkn/python/tests/unit/test_architecture.py`, `usecases/odkn/python/tests/unit/README.md`, and `usecases/odkn/python/tests/blackbox/test_legacy_shims.py` (Modify)

*   **Type / Scope:** Package Root Exports, Reference Introspection, & Mechanical Architecture Gates.
*   **Proposed Changes:**
    1.  Re-export `CATALOG_FORMAT_VERSION`, `CatalogExportError`, `CatalogExportOptions`, `CatalogExportReport`, and `export_catalog_dirs` in `odkn.__all__` (`88 -> 93` public exports) and update `src/odkn/README.md`.
    2.  In `scripts/generate_reference.py`: add `"export_catalog"` to `ODKNClient` methods, add `"list_all_entries"` to `BundleVerifier` methods, categorize the 5 new root exports, replace hardcoded `"88 Public Exports"` with `{len(odkn.__all__)} Public Exports` and hardcoded `` `12` `StrEnum`s `` with `` `{len(strenums)}` `StrEnum`s ``, and regenerate `API_REFERENCE.md`.
    3.  In `tests/unit/test_architecture.py`: define `NEW_5_CATALOG_EXPORTS`, rename `EXPECTED_88_ALL` to `EXPECTED_93_ALL` across all 4 lines / 5 token occurrences (`L147`, `L461` including `== 88` -> `== 93`, `L598`, `L706` x2), and update `tests/unit/README.md` (`88 -> 93`).
    4.  In `tests/blackbox/test_legacy_shims.py`: update `assert len(odkn.__all__) == 93` (keeping `15` legacy shim modules and `164` shim symbols unchanged).
*   **Rationale:** Keeps all automated export, AST, and reference-sync fitness gates green.

#### 15. `usecases/odkn/python/tests/unit/test_catalog_export.py` (Create) & `usecases/odkn/python/tests/unit/README.md` (Modify)

*   **Type / Scope:** White-Box In-Memory Unit & Workflow Anti-Oracle Hypothesis Test Suite.
*   **Proposed Changes:** Test `domain/catalog_rules.py` and `application/catalog_export.py` over `MemoryBundle` + `InMemoryBundleWriter` using in-memory parser/contract/schema stubs (including a stub `catalog_export_schema` since `tests/unit/conftest.py` blocks disk reads), and document `test_catalog_export.py` in `tests/unit/README.md`:
    *   **Phase 1 Fail-Closed Tests:** `policy_corrupted` in `discovery` mode, `degraded_layers["access"]`, unreadable `.md`, and IPI hits in Markdown, `.access.json`/`.policy.json`, `x-*` extensions, `ContractField.(field, description)`, and sampled CSV cells.
    *   **Phase 2 Admission, Dataspace Taxonomy, Scrubbing & Previews:** `tlp_ceiling: TLP:AMBER` mixed bundle with `bundle_restricted = True`; full TLP × `L0`–`L3` admission matrix (`TLP:CLEAR` × `{None, L0, L1}` -> `PUBLIC`/`PUBLIC`/`RESTRICTED`, policy-less `server-sql`/`cli-sandbox` -> `RESTRICTED`, `TLP:CLEAR`+`L2` Phase 1 `ODKN-E012` abort, untagged `L2`/`L3` under unset ceiling AND under `root.tlp_ceiling: TLP:GREEN` both failing closed as `TLP:AMBER`, `TLP:GREEN` × `{None, L0, L1, L2, L3}` with `L2`/`L3` omitted at `TLP:CLEAR` and admitted metadata-only at `TLP:GREEN` with zero preview, `observed_profile is None`, stripped `distributions[]`/`cli-sandbox` internals, `access_rights == "NON_PUBLIC"`, EU `dct:accessRights` URI, `dcat:dataset`/`dcat:service` separation, multi-value sorted `access_kinds_pipe` including v0.4 `data-service`, `auth_schemes_pipe` omitting `"none"`, `has_odrl_policy`, and `L2`+`has_personal_data: true` NOT incrementing `previews_omitted_personal_data`); unsigned `.policy.json` without `.access.json` rejected under `--min-trust production|regulated`; v0.4 writable `data-service` (`read_only: false`) Trust-omitted in `discovery` mode; unset `root.tlp_ceiling` + explicit `TLP:GREEN` concept producing `exported_tlp_ceiling == "TLP:GREEN"`; reverse-join monotonic TLP guard (`TLP:GREEN` `Variable`/`Crosswalk` excluded from `TLP:CLEAR` `Dataset` inline rollups and `llms-full.txt`); `docItem.governance_hint` stripping `has_personal_data` and `odrl_policy_ref.path` at all TLP levels; all 8 scrub surfaces (OKF §6.2 path fields, reference-style/image/HTML links, out-of-bundle escaping links like `../../METHODOLOGY.md`, `ODKN-E011` `TLP_UPWARD_REFERENCE` on `> max_tlp` prose links vs plain-text unlinking on `< min_trust` omissions, Surface 7 two-arg `relation_filter`); `Variable.resource` contract resolution via `asset_reader` (including `tlp_omitted_assets` fail-closed and `--min-trust`-omitted contract skip); `primary_signer_role` (`custodian > curator > observer > None`) and `primary_signer_subject`; `has_personal_data: true` silent preview omission and newline-buffered `scan_pii()` warning without public beacon.
    *   **Serialization, Options & Discovery:** CSV formula neutralization preserving negative `bbox_*` floats, `x-*` and generic fenced code-block extraction, inline `Crosswalk` warnings on `odkn_category == "data"` concepts, `12 MiB` discovery segmentation (`segments[]` metadata), `CatalogExportOptions.allow_empty` (including `dcat:dataset: []` and `dcat:service: []`), `CatalogExportOptions.max_preview_rows` bounds (`0`, `-1`, `201`), and `llms.txt` exclusion of `TLP:GREEN`.
    *   **Hypothesis Workflow Anti-Oracle Byte-Equivalence Test** (located in `tests/unit/` because `test_architecture.py` permits `odkn.application.*` in `tests/unit/`): guard import with `pytest.importorskip("hypothesis")` (failing closed when `ODKN_REQUIRE_HYPOTHESIS=1`) and use non-charmap strategies (`st.sampled_from`, `st.integers`, `st.booleans`, `st.lists`) compatible with `tests/unit/conftest.py`'s file-open guard. Parameterize across `max_tlp in ("TLP:CLEAR", "TLP:GREEN")` and `root.tlp_ceiling in (None, "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER")`, asserting for randomized unsigned (or re-signed pruned) admitted subgraphs paired with `> max_tlp` and untagged `L2`/`L3` concepts that `export(mixed_bundle, max_tlp=...)` produces identical file maps and bytes to `export(admitted_only_bundle, max_tlp=...)`.
*   **Rationale:** Sustains `>= 95%` branch coverage on `domain/` and `application/` without disk I/O or air-gapped Hypothesis collection failures.

#### 16. `usecases/odkn/python/tests/property/test_prop_catalog_anti_oracle.py` (Create) & `usecases/odkn/python/tests/property/README.md` (Modify)

*   **Type / Scope:** Pure-Domain Hypothesis Property Suite (importing strictly `odkn.domain.*`).
*   **Proposed Changes:** Verify across randomized Hypothesis inputs, and document `test_prop_catalog_anti_oracle.py` in `tests/property/README.md`:
    1.  `pack_items_by_size` determinism, completeness (every admitted key appears in exactly one pack), and `<= max_bytes` ceiling;
    2.  `serialize_csv_rows` preserves pure negative `float64` coordinates unchanged while neutralizing string formula cells;
    3.  `scrub_or_check_markdown_links` never alters fenced code blocks and is idempotent on scrubbed Markdown.
*   **Rationale:** Complies with `test_architecture.py`'s strict `tests/property/` import rule while checking core domain invariants.

#### 17. `usecases/odkn/python/tests/integration/test_fs_and_archives.py` (Modify)

*   **Type / Scope:** Filesystem Staging, Rollback, Streaming-Hash & Archive Integration Tests (under `tests/integration/conftest.py` zero-socket guard).
*   **Proposed Changes:** Verify `BundleFS.open_bounded_stream(..., max_bytes=256 * 1024, compute_full_sha256=True)` computes the exact full-file SHA-256 on a `> 300 KiB` CSV while buffering `<= 256 KiB`, `stage_and_replace_export_dir` two-phase replacement of non-empty existing directories, rollback preserving prior files on mid-export exception, stale-file deletion when a concept is elevated from `TLP:CLEAR` to `TLP:AMBER`, symlink rejection on `output_dir`, refusal of `/` and paths equal to / inside / **ancestors** of source bundles, and direct `.tar.gz`/`.zip` archive export without bundle mutation.
*   **Rationale:** Verifies real OS filesystem safety, bounded streaming SHA-256 verification, and archive immutability.

#### 18. `usecases/odkn/python/tests/blackbox/test_cli_commands.py`, `usecases/odkn/python/tests/blackbox/test_sdk_client.py`, and `usecases/odkn/python/README.md` (Modify)

*   **Type / Scope:** Public CLI/SDK Contract Tests & User Documentation.
*   **Proposed Changes:**
    1.  In `test_cli_commands.py`: test `odkn catalog export` over multi-bundle `samples/lapaz_movilidad` + `samples/presupuesto_longitudinal`, `--no-default-trust-config`, `--now` and `SOURCE_DATE_EPOCH` byte reproducibility across two output directories, `--emit-csv`, `--allow-empty` (`exit = 0`) vs default empty (`exit = 1`), `--max-preview-rows` bounds (`0`, `-1`, `201`), `--audit-report` inside (`exit = 2`) vs outside `-o <dir>`, `--json` stdout on `exit = 0`/`1`, persistent `--state-dir` single-pass idempotence, and `TLP:GREEN` with/without `--acknowledge-static-exposure` (including an end-to-end `TLP:GREEN` + `L2` fixture verifying `catalog_nodes.ndjson` Dataspace columns against `$defs.catalogNodeRow`, `preview_pack is None`, `catalog.jsonld` `http://www.w3.org/ns/dcat#` + `dct:accessRights` EU URI, `llms.txt` exclusion, and `exported_tlp_ceiling == "TLP:GREEN"`).
    2.  In `test_sdk_client.py`: test `ODKNClient(min_trust=..., allow_default_paths=False).export_catalog(...)` (including `min_trust` override and unnamed `ReadableBundlePort` `ValueError`).
    3.  In `usecases/odkn/python/README.md`: update export counts (`88 -> 93`), document `odkn catalog export`, `ODKNClient.export_catalog`, and the `catalog_format_version: "1.0.0"` contract.
*   **Rationale:** Verifies public CLI/SDK contracts and documents downstream consumption.

### Verification Plan

*   **Static Analysis & Linting:**
    *   `cd usecases/odkn/python && ruff check src tests scripts` (`0` warnings/errors).
*   **Architectural & API Reference Parity:**
    *   `cd usecases/odkn/python && PYTHONPATH=src pytest -m arch` (verifies pure-stdlib walls in `domain/` and `application/`, `tests/property/` import boundary, zero adapter imports in `entrypoints/`, `93` root exports, `12` `StrEnum`s, and `164` legacy shim symbols).
    *   `cd usecases/odkn/python && PYTHONPATH=src python3 scripts/generate_reference.py --check` (verifies `API_REFERENCE.md` matches live code byte-for-byte).
*   **Unit, Property, Integration, Blackbox & Conformance Suites + Dual Branch Coverage Gates:**
    *   `cd usecases/odkn/python && ODKN_REQUIRE_HYPOTHESIS=1 HYPOTHESIS_PROFILE=ci PYTHONPATH=src pytest --cov=odkn --cov-branch --cov-fail-under=90` (passes all five partitions with `tests/integration/` enforcing zero network sockets).
    *   `cd usecases/odkn/python && python3 -m coverage report --include="*odkn/domain/*,*odkn/application/*" --fail-under=95` (enforces `>= 95%` branch coverage on `domain/` + `application/`).
*   **Wheel & Sdist Packaging Audit:**
    *   `cd usecases/odkn/python && python3 scripts/release.py verify-dist` (builds wheel/sdist, verifies `py.typed`, all `11` bundled `_schemas/*.schema.json` files, `METADATA`, and zero test/worktree leakage; pass `--no-isolation` in air-gapped environments).
*   **Multi-Bundle Sample Smoke Check (Read-Only Input):**
    *   Run `PYTHONPATH=usecases/odkn/python/src python3 -m odkn catalog export usecases/odkn/samples/lapaz_movilidad usecases/odkn/samples/presupuesto_longitudinal --no-default-trust-config --now 2026-12-07T00:00:00Z -o <tmp_dir_1>` and repeat into `<tmp_dir_2>`, verifying identical SHA-256 checksums across all emitted files and zero errors against `odkn-catalog-export.schema.json`.

---

<!-- Provenance: Drafted and audited via EGM (Stages 5-9 resolved). -->

*Drafted with EGM*
