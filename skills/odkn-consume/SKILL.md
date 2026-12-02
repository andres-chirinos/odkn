---
name: odkn-consume
description: Guide for AI agents consuming Open Data Knowledge Network (ODKN v0.3) bundles over OKF v0.3 via local files or MCP.
---

# Consuming ODKN v0.3 Bundles

## 1. Local-First Contract Reading
- Always read local `path:` assets (`odcs.yaml`, `openapi.yaml`, `datapackage.json`) before consulting remote `ref:` URLs.
- Never fetch `http://` URLs; `http://` is only a logical RDF/CURIE identifier.
- Check `status`: if `status: deprecated`, rely exclusively on local `path:` snapshots and follow `superseded_by`.

## 2. Interpreting Orthogonal Trust Signals
Never conflate narrative curation, cryptographic authorship, publisher origin proofs, and external drift monitoring:

- **`trust_tier` (OKF §5.3):** `unverified | machine-confirmed | human-reviewed`, plus `is_stale`. Reflects frontmatter review metadata.
- **`crypto_tier`:** `unsigned | automation-signed | human-signed | institution-signed`. Derived strictly from offline cryptographic verification against node-trusted providers in `~/.config/odkn/trust_providers.yaml`.
- **`crypto_verified`:** `true` only when `crypto_tier != "unsigned"` and no `ODKN-E007` error exists on any node-trusted attestation.
- **`origin_verified`:** `true` only when `.odkn/origins/<concept_id>.origin.json` proves the cooperative publisher signed the underlying data bytes and matches the concept's `target_ref`.
- **`drift_status` & `observed_attestation`:** External CI observation from `.odkn/drift/` (`ok | drifted | network_error | skipped_deprecated | unknown`). `ok` does not imply `origin_verified`.

## 3. Enforcing `--min-trust` Profiles
- `discovery`: Gradual mode (OKF §11.2). Unsigned concepts remain readable (`crypto_verified: false`); corrupted signatures (`ODKN-E007`) are always rejected.
- `production`: Requires `human-signed` or `institution-signed` with `crypto_verified: true`.
- `regulated`: Requires `trust_tier: human-reviewed`, `is_stale: false`, `crypto_tier: institution-signed`, `crypto_verified: true`, and `origin_verified: true` whenever `distributions[]` declares a `ref:`.
