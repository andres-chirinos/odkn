# Developer & Documentation Scripts (`scripts/`)

## Overview

Deterministic maintenance and multi-agent workspace scripts for `usecases/odkn/python/`. `agent_worktree.py` uses only the Python standard library (with `git >= 2.31`), and `generate_reference.py` requires only the `odkn` runtime dependencies (`click`, `pyyaml`, `jsonschema`, `cryptography`) with zero external doc-generator packages.

## Scripts

- **`generate_reference.py`:** Introspects the live Click CLI (`odkn.entrypoints.cli`), `MCPServer` JSON-RPC 2.0 surface (`odkn.entrypoints.mcp_stdio`), root SDK exports (`odkn.__all__`), hexagonal Driven Port `Protocol`s (`odkn.domain.ports`), port-injected `odkn.application` workflows, packaged JSON Schemas (`odkn._schemas`), and legacy flat-module shims to emit [`API_REFERENCE.md`](../API_REFERENCE.md).
- **`agent_worktree.py`:** Creates, lists, and removes non-symlink, lock-serialized Git worktrees under `<repo_root>/.worktrees/<prefix>--<slug>` enforcing branch naming (`<rfc|feat|fix|docs|chore>/<slug>`) per [`docs/GIT_AND_AGENT_WORKFLOW.md`](../../../../docs/GIT_AND_AGENT_WORKFLOW.md).

## Usage (from `usecases/odkn/python/`)

- **Regenerate `API_REFERENCE.md`:** `PYTHONPATH=src python3 scripts/generate_reference.py`
- **Verify zero drift in CI:** `PYTHONPATH=src python3 scripts/generate_reference.py --check`
- **Create an agent worktree:** `python3 scripts/agent_worktree.py create feat/adapters-demo --base origin/main`
- **List active worktrees:** `python3 scripts/agent_worktree.py list --json`
- **Remove a clean worktree:** `python3 scripts/agent_worktree.py remove feat/adapters-demo`
