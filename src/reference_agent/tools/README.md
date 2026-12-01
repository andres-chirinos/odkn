# Tools

## Overview
ADK function tools and shared per-run execution context providing bundle document I/O, source inspection, and budget/scope-guarded web fetching.

## Interface
- `ToolContext`, `WebState`, `set_context`, `get_context`, `set_web_state`, `get_web_state`, `clear_web_state`, `is_web_pass` `[context.py:ToolContext]` `[context.py:WebState]` `[context.py:set_context]` `[context.py:get_context]` `[context.py:set_web_state]` `[context.py:get_web_state]` `[context.py:clear_web_state]` `[context.py:is_web_pass]` - Module-global tool and web-crawl state lifecycle helpers.
- `read_existing_doc(concept_id)`, `write_concept_doc(concept_id, frontmatter, body)` `[bundle_tools.py:read_existing_doc]` `[bundle_tools.py:write_concept_doc]` - Read/write OKF concept markdown documents in `ctx.bundle_root`.
- `list_concepts()`, `read_concept_raw(concept_id)`, `sample_rows(concept_id, n=5)` `[source_tools.py:list_concepts]` `[source_tools.py:read_concept_raw]` `[source_tools.py:sample_rows]` - Source discovery, metadata reading, and row sampling tools.
- `fetch_url(url)` `[web_tools.py:fetch_url]` - Host-, prefix-, substring-, budget-, and hop-depth-enforced web page fetcher.

## Invariants
- `get_context()` and `get_web_state()` raise `RuntimeError` when module globals `_ctx` or `_web` are unset `[context.py:get_context]` `[context.py:get_web_state]`.
- `write_concept_doc` auto-populates `generated`, reorders keys per `_PREFERRED_KEY_ORDER`, validates `OKFDocument`, preserves existing `plain_timestamps`, and during `is_web_pass()` rejects writes to existing `"BigQuery Table"` docs if any `# Schema` field is dropped or `sources` count shrinks `[bundle_tools.py:write_concept_doc]`.
- `read_concept_raw` raises `ValueError` for unknown `concept_id`, while `sample_rows` returns `{"rows": [], "note": ...}` on unknown concepts or sampling errors `[source_tools.py:read_concept_raw]` `[source_tools.py:sample_rows]`.
- `fetch_url` enforces `http`/`https`, non-empty host, `allowed_hosts`, `allowed_path_prefixes`, `denied_path_substrings`, deduplicated `visited` URLs, `max_pages`, and `max_depth` reachability from pre-seeded `url_depth` entries `[web_tools.py:fetch_url]` `[context.py:set_web_state]`.

## Side Effects
- `set_context`, `set_web_state`, and `clear_web_state` mutate module-level globals `_ctx` and `_web` `[context.py:set_context]` `[context.py:set_web_state]` `[context.py:clear_web_state]`.
- `read_existing_doc` and `write_concept_doc` read/write files and create directories under `ctx.bundle_root` `[bundle_tools.py:read_existing_doc]` `[bundle_tools.py:write_concept_doc]`.
- `list_concepts`, `read_concept_raw`, and `sample_rows` delegate to `ctx.source` `[source_tools.py:list_concepts]` `[source_tools.py:read_concept_raw]` `[source_tools.py:sample_rows]`.
- `fetch_url` mutates `WebState.visited`, `WebState.fetched_count`, and `WebState.url_depth` and performs HTTP requests via `fetch_and_parse` `[web_tools.py:fetch_url]`.

## Verification
- Run: `pytest`
