# Reference Agent

## Overview
Top-level package for the OKF reference agent: builds Google ADK agents for BigQuery and web documentation ingestion, orchestrates two-pass bundle enrichment and index regeneration, and exposes the CLI (`enrich` and `visualize`).

## Interface
- `__version__` `[__init__.py:__version__]` - Package version string (`"0.1.0"`).
- `DEFAULT_MODEL`, `build_bq_agent(model=DEFAULT_MODEL)`, `build_web_agent(model=DEFAULT_MODEL)` `[agent.py:DEFAULT_MODEL]` `[agent.py:build_bq_agent]` `[agent.py:build_web_agent]` - ADK `Agent` factories wired with instruction prompts and function tools.
- `ReferenceRunner` (`enrich_concept`, `run_web_pass`, `enrich_all`) `[runner.py:ReferenceRunner]` - Orchestrates source concept enrichment, optional web crawl pass, and `index.md` regeneration.
- `main(argv: list[str] | None = None) -> int` `[cli.py:main]` `[__main__.py:main]` - CLI entry point supporting `enrich` and `visualize` subcommands.
- Subdirectories:
  - `./bundle/README.md`: [./bundle/README.md](./bundle/README.md) - OKF document parsing, path mapping, trust/staleness logic, and `index.md` generation.
  - `./sources/README.md`: [./sources/README.md](./sources/README.md) - Abstract `Source` interface and `BigQuerySource`.
  - `./tools/README.md`: [./tools/README.md](./tools/README.md) - ADK function tools and shared `ToolContext`/`WebState`.
  - `./viewer/README.md`: [./viewer/README.md](./viewer/README.md) - Self-contained HTML graph visualization generator.
  - `./web/README.md`: [./web/README.md](./web/README.md) - HTML page fetcher and Markdown converter.

## Invariants
- `build_bq_agent` and `build_web_agent` load `reference_instruction.md` and `web_ingestion_instruction.md` from `reference_agent.prompts` `[agent.py:_load_prompt]` `[agent.py:build_bq_agent]` `[agent.py:build_web_agent]`.
- `ReferenceRunner.__init__` initializes global `ToolContext` via `set_context` and defaults `web_allowed_hosts` to seed URL netlocs when omitted `[runner.py:ReferenceRunner.__init__]`.
- `ReferenceRunner.run_web_pass` always resets web state via `clear_web_state()` in a `finally` block `[runner.py:ReferenceRunner.run_web_pass]`.
- `ReferenceRunner.enrich_all` validates all `only` concept IDs exist before enriching, raising `ValueError` on missing concepts, then runs BQ pass, web pass, and `regenerate_indexes` `[runner.py:ReferenceRunner.enrich_all]`.
- `cli.main` requires `enrich` or `visualize`; `--source bq` requires `--dataset`; `--no-web` drops all web seeds `[cli.py:_parser]` `[cli.py:_build_source]` `[cli.py:_collect_seeds]`.

## Side Effects
- `ReferenceRunner.__init__` creates `bundle_root` on disk and mutates global `ToolContext` `[runner.py:ReferenceRunner.__init__]`.
- `ReferenceRunner.enrich_all` executes ADK/Gemini model turns, BigQuery API calls, HTTP fetches, and writes concept `.md` and `index.md` files under `bundle_root` `[runner.py:ReferenceRunner.enrich_all]` `[runner.py:ReferenceRunner.run_web_pass]`.
- `cli.main` configures root `logging`, throttles third-party loggers to `WARNING`, and writes summary output to `sys.stderr` `[cli.py:main]`.

## Verification
- Run: `pytest`
