# attesters

## Overview
Deterministic attestation package for verifying Attested Computations executed on `runtime: bigquery` (`[sql_equality.py]`). Validates receipt provenance (executed SQL matches sanctioned SQL after normalization) and value fidelity (displayed value matches first result cell) without LLM or network calls.

## Interface
- `attest(*, sanctioned_sql: str, receipt: dict[str, Any], claimed_value: Any) -> dict[str, Any]` (`[sql_equality.py:attest]`) — Keyword-only entrypoint returning `{"ok": bool, "reason": str | None, "details": dict[str, Any]}`.
- `_canonicalize(sql: str) -> str` (`[sql_equality.py:_canonicalize]`) — Internal normalization helper stripping comments, collapsing whitespace, and uppercasing SQL keywords in `_KEYWORDS`.

## Invariants
- `receipt.get("executed_sql")` must be truthy; missing or empty values return `ok: False` with `receipt_keys` in `details` (`[sql_equality.py:attest]`).
- `_canonicalize(sanctioned_sql)` must equal `_canonicalize(executed_sql)` after stripping `--` and `/* ... */` comments, collapsing whitespace, and uppercasing only `_KEYWORDS` while preserving identifier casing (`[sql_equality.py:_canonicalize]`, `[sql_equality.py:attest]`).
- Named bind variables (`@name`) are compared symbolically in canonical SQL and their bound values are not inspected (`[sql_equality.py]`).
- `receipt.get("result")` must not be `None`, and `result[0]` (when `result` is a `list`) or `result` (scalar) must equal `claimed_value` (`[sql_equality.py:attest]`).
- Callers must refuse to display `claimed_value` when `verdict["ok"]` is `False` (`[sql_equality.py:attest]`).

## Side Effects
- None (`[sql_equality.py]`) — Pure in-memory string/regex comparison; makes no network calls, disk accesses, state mutations, or LLM calls.

## Verification
- Run: `pytest`
