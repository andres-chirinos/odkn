# odkn.domain

## Overview

Pure allowlisted Python standard-library domain core for ODKN: Ubiquitous Language `StrEnum`s, self-validating `frozen=True` Value Objects, in-memory bundle representations (`MemoryBundle`, `OverlayBundle`), Driven Port `Protocol` contracts (`ports.py`), and stateless validation, trust, Crosswalk, schema-markdown, and drift policies.

## Interface

- **Models & `StrEnum`s (`models.py`):** `Finding`, `AttributionResult`, `VerificationReport`, `VerifyConceptResult`, `VerifiedConceptView`, `NodeProviderOverride`, `NodeTrustConfig`, `BundleSizeLimitError`, `ContractField`, `VariableBinding`, `ContractParseError`, `CatalogExportError`, `CatalogExportOptions`, `CatalogExportReport`, `CATALOG_FORMAT_VERSION`, `ProfileResult`, `OKFDocument`, `ConceptEntry`, `ValidationOptions`, `BundleVerifyResult`, `ProviderEvidence`, `sort_findings`, and the `12` canonical `StrEnum`s aligned with `usecases/odkn/GLOSSARY.md`.
- **Value Objects (`value_objects.py`):** `ConceptId`, `BundleRelPath`, `Sha256Digest`, `Timestamp`, `HalfOpenInterval`, `SecurityClassification`.
- **Driven Ports & Pure Registries (`ports.py`):** `ReadableBundlePort`, `AtomicBundleWriterPort`, `SnapshotStateStorePort`, `GitRevisionProbePort`, `ProviderLookupPort`, `VerificationProvider`, `ContractSchemaAdapter`, `DistributionProfiler`, `ContractAdapterRegistry`, `ProfilerRegistry`, `VerificationContext`, `VerifyOptions`, `BoundedStream`, `SnapshotCheckResult`.
- **Policies (`tlp.py`, `security.py`, `okf_rules.py`, `trust_policy.py`, `crosswalk_rules.py`, `schema_markdown.py`, `drift_rules.py`, `catalog_rules.py`, `memory_bundle.py`):** Stateless rules, static catalog projection/scrubbing, and pure in-memory bundle traversal.

## Invariants

- **Pure-Stdlib Allowlist:** Allowed runtime stdlib modules are strictly `__future__`, `base64`, `binascii`, `bisect`, `collections`, `collections.abc`, `contextlib`, `copy`, `csv`, `dataclasses`, `datetime`, `decimal`, `enum`, `functools`, `hashlib`, `heapq`, `io` (`StringIO`/`BytesIO` only), `itertools`, `json`, `math`, `operator`, `posixpath`, `re`, `string`, `types` (`MappingProxyType` only), `typing`, `unicodedata`, and `urllib.parse` (`pathlib.Path` permitted only inside `if TYPE_CHECKING:`).
- **Zero Side-Effect Boundary:** Zero `open()`, `__import__`, `eval`, `exec`, or `compile` calls; zero imports from `odkn.application`, `odkn.adapters`, `odkn.entrypoints`, `odkn._wiring`, or third-party libraries; `ports.py -> models.py` is one-way.

## Side Effects

- **None:** 100% deterministic in-memory evaluation.

## Verification

- **Unit & Property Suites:** `cd usecases/odkn/python && PYTHONPATH=src pytest tests/unit tests/property -v`
