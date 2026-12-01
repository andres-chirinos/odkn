# okf-generate/scripts

## Overview
Conformance and field-shape validator (`validate.py`) for Open Knowledge Format (OKF) v0.3 bundles. Evaluates reserved files (`index.md`, `log.md`), YAML frontmatter syntax, provenance/lifecycle/staleness fields, Markdown body links/footnotes, and Attested Computation contracts.

## Interface
- `validate.py:main` (`validate.py BUNDLE_ROOT [--json] [--strict] [--now DATETIME]`): CLI entry point returning `0` (conformant, and warning-free under `--strict`), `1` (errors, or warnings under `--strict`), or `2` (usage/setup failure).
- `validate.py:Checker`: Stateful bundle validator implementing `run()`, `frontmatter()`, `check_index()`, `check_log()`, `check_markdown()`, `check_strings()`, `check_tags()`, `check_lifecycle()`, `check_generated()`, `check_verified()`, `check_sources()`, `check_window()`, `check_stale_after()`, `check_computation()`, `check_body()`, `check_actor()`, `check_timestamp()`, `check_path_field()`, and `resolve_path()`.
- `validate.py:Finding`, `validate.py:DuplicateKeyError`, `validate.py:_Loader`.
- `validate.py:split_frontmatter`, `validate.py:starts_with_frontmatter`, `validate.py:prose_lines`, `validate.py:computation_fences`, `validate.py:version_tuple`, `validate.py:parse_timestamp`, `validate.py:blank`, `validate.py:as_list`.

## Invariants
- Skips dot-paths and targets resolving outside `bundle` root (`validate.py:Checker.run`, `validate.py:Checker.inside`).
- Rejects duplicate YAML mapping keys (`E007`) and non-mapping or unclosed frontmatter (`E002`) via `_Loader` and `split_frontmatter` (`validate.py:_Loader`, `validate.py:Checker.frontmatter`).
- Enforces reserved-file rules: non-root `index.md` and any `log.md` must have no frontmatter (`E004`, `E006`), and `log.md` `## ` headings must be `YYYY-MM-DD` (`E005`) (`validate.py:Checker.check_index`, `validate.py:Checker.check_log`).
- Requires non-empty string `type` for concepts (`W120`) and validates `Attested Computation` contracts (`runtime`, computation block/field, `parameters`, `executor.resource`/`executor.receipt`, `attester.resource`) (`validate.py:Checker.check_markdown`, `validate.py:Checker.check_computation`).
- Exits `2` on missing `PyYAML`, non-directory `BUNDLE_ROOT`, or invalid `--now`; exits `1` on errors or `--strict` warnings (`validate.py:sys.exit`, `validate.py:main`).

## Side Effects
- Reads `index.md` and `*.md` files under `BUNDLE_ROOT` from disk and probes path existence with `Path.exists()` (`validate.py:Checker.read_okf_version`, `validate.py:Checker.run`, `validate.py:Checker.resolve_path`).
- Writes findings summary or JSON report to `stdout` and errors to `stderr` (`validate.py:main`).
- Calls `sys.exit(2)` at import time if `PyYAML` cannot be imported (`validate.py:sys.exit`).

## Verification
- Run: `pytest`
