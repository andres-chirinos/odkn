# okf-consume/scripts

## Overview
Frontmatter-first CLI scanner for Open Knowledge Format (OKF) v0.3 bundles (`scan.py`). Lists bundle concepts with derived trust tier, lifecycle status, replacement links, and staleness without loading full concept bodies unless `--grep` is specified.

## Interface
- `scan.py:main` (`scan.py BUNDLE_ROOT [--type TYPE] [--tag TAG] [--grep TEXT] [--current] [--stale] [--deprecated] [--unverified] [--now DATETIME] [--json]`): CLI entry point returning `0` on success or `2` on setup/usage error.
- `scan.py:Bundle`: Resolves bundle metadata (`index.md`), `okf_version`, `root_fallback` (for `<= 0.2` or undeclared versions), `inside(path)`, and `concept_id(source, target)`.
- `scan.py:describe`: Computes concept metadata record (`id`, `path`, `type`, `title`, `trust`, `status`, `current`, `replacement_id`, `stale`, `notes`).
- `scan.py:matches`: Applies `--type`, `--tag`, `--grep`, `--current`, `--stale`, `--deprecated`, and `--unverified` filters.
- `scan.py:read_frontmatter`, `scan.py:parse_timestamp`, `scan.py:blank`, `scan.py:as_list`, `scan.py:as_tags`, `scan.py:freshness`, `scan.py:_Loader`.

## Invariants
- Skips `index.md`, `log.md`, any path with a segment starting with `.`, and paths resolving outside `bundle.root` (`scan.py:Bundle.inside`, `scan.py:main`).
- Treats a `.md` file as a concept only when YAML frontmatter parses as a mapping with a non-empty string `type` (`scan.py:read_frontmatter`, `scan.py:main`).
- Preserves timestamps as raw author-written strings via `_Loader` and accepts only RFC 3339 date or date-time strings (`scan.py:_Loader`, `scan.py:parse_timestamp`).
- Combines all active CLI filters with logical AND (`scan.py:matches`).
- Computes `trust` solely from current `verified` events (`by` non-blank, valid `at`, and `at >= generated_at` when `generated_at` exists) (`scan.py:describe`).
- Exits with code `2` when `PyYAML` is missing, `BUNDLE_ROOT` is not a directory, or `--now` is invalid (`scan.py:sys.exit`, `scan.py:main`).

## Side Effects
- Reads `index.md` and `*.md` files under `BUNDLE_ROOT` from disk; reads full file bodies when `--grep` is supplied (`scan.py:Bundle.__init__`, `scan.py:read_frontmatter`, `scan.py:matches`).
- Writes text or JSON output to `stdout` and diagnostic messages to `stderr` (`scan.py:main`).
- Calls `sys.exit(2)` at import time if `PyYAML` cannot be imported (`scan.py:sys.exit`).

## Verification
- Run: `pytest`
