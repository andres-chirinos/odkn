# Git, Pull Request, Release Tagging & Multi-Agent Workflow

This document defines the branching topology, Pull Request governance, component-scoped release tagging, and concurrent multi-agent execution protocol for the **Open Data Knowledge Network (ODKN)** and **Open Knowledge Format (OKF)** repository.

> [!NOTE]
> **Normative Alignment & Remotes:** Specification lifecycle states (`Draft -> Proposed -> Implemented -> Normative -> Deprecated`) and OKF v0.3 compatibility rules are governed by [`usecases/odkn/STANDARDS_PROCESS.md`](../usecases/odkn/STANDARDS_PROCESS.md) and [`CONTRIBUTING.md`](../CONTRIBUTING.md). In this repository setup, `origin` points to the active ODKN development repository (or contributor fork) and `upstream` tracks the vendor-neutral `open-knowledge-format/open-knowledge-format` repository.

---

## 1. Branching Topology

The repository uses a **Trunk-Based / GitHub Flow** model with two permanent branches and short-lived topic branches:

| Branch Pattern | Lifespan | Purpose & Rules |
| :--- | :--- | :--- |
| `main` | Permanent | Primary ODKN specification, schemas, conformance suites, Python SDK, and skills trunk. Always green; changes land via Pull Requests with *"Require branches to be up to date before merging"* enabled. |
| `okf-v0.3` | Permanent | Clean tracking branch for `upstream` OKF v0.3 plus minimal `src/reference_agent/` hygiene (excludes `usecases/odkn/`). |
| `rfc/<slug>` | Short-lived | Design proposals in `docs/designs/odkn-<slug>.md` (`Status: Draft` / `Proposed`) opened for line-by-line review prior to large implementations. |
| `feat/<slug>` | Short-lived | Backward-compatible features across a single module or spec boundary (e.g., `feat/adapters-parquet`, `feat/spec-shacl`). |
| `fix/<slug>` | Short-lived | Bug fixes, security hardening, or conformance corrections. |
| `docs/<slug>` | Short-lived | Documentation, sample bundles, or reference updates. |
| `chore/<slug>` | Short-lived | CI workflows, tooling, or dependency maintenance. |

```mermaid
flowchart LR
    Upstream["upstream/main (OKF v0.3)"] --> OKFBranch["okf-v0.3"]
    Main["main (Protected Trunk)"] --> RFC["rfc/{slug} (Design PR)"]
    RFC -->|"--no-ff merge"| Main
    Main --> WtA["feat/adapters-x (.worktrees/...)"]
    Main --> WtB["feat/domain-y (.worktrees/...)"]
    WtA -->|"PR + CI Gates + --no-ff"| Main
    WtB -->|"PR + CI Gates + --no-ff"| Main
    Main --> Tags["Annotated Tags (odkn-spec-v* / odkn-py-v*)"]
```

---

## 2. Commit Discipline & Pull Request Lifecycle

### 2.1 Atomic Conventional Commits

Every commit inside a Pull Request MUST be an atomic, passing milestone formatted with **Conventional Commits**:

- `<type>(<scope>): <imperative summary>` — where `<type>` is one of `feat`, `fix`, `refactor`, `test`, `docs`, `ci`, `build`, or `chore` (e.g., `refactor(odkn): extract pure domain layer and value objects`).
- Each commit SHOULD leave linting and unit tests green so `git bisect` remains reliable.

### 2.2 Two-Track Discussion & Review Flow

1. **Architectural or Normative Changes (`rfc/<slug>`):** Optionally open a scoping `[RFC]` Issue (`.github/ISSUE_TEMPLATE/rfc_design.yml`) or go straight to a focused `rfc/<slug>` PR introducing `docs/designs/odkn-<slug>.md` (including the mandatory RFC 2360 *Security & Privacy Considerations* section per [`STANDARDS_PROCESS.md` §4](../usecases/odkn/STANDARDS_PROCESS.md)). Reviewers discuss trade-offs inline on the Markdown lines before approving transition from `Draft` to `Proposed`.
2. **Incremental Implementation (`feat/*`, `fix/*`):** Open a **Draft PR** (`gh pr create --draft`) early so ongoing milestone commits, touched files, and CI status are visible to maintainers and peer agents. Mark Ready for Review once all local gates pass.

### 2.3 Merge Strategy (`--no-ff`)

Pull Requests MUST be integrated into `main` via **Merge Commit (`--no-ff` / `gh pr merge <N> --merge`)** by a repository maintainer after review approval:

- Preserves individual atomic milestone commits inside the PR history.
- Records an explicit `Merge pull request #N` node linking the commit graph back to the PR discussion and review audit trail.

---

## 3. Component-Scoped SemVer & Release Tagging

Because this monorepo houses both the language-independent ODKN specification and the Python reference SDK, releases use **prefixed annotated Git tags** on `main` (verified automatically by `.github/workflows/release-tags.yml`):

| Tag Prefix | Target Artifact | Source of Truth | When to Tag |
| :--- | :--- | :--- | :--- |
| `odkn-spec-vX.Y.Z` | Normative ODKN profile, `usecases/odkn/{schema,conformance}/` | `usecases/odkn/README.md` & JSON Schemas | New normative rules, error codes, schema definitions, or conformance tiers graduate on `main`. |
| `odkn-py-vX.Y.Z` | Python SDK, CLI, and MCP server (`usecases/odkn/python/`) | `usecases/odkn/python/pyproject.toml` & `odkn.ODKN_VERSION` | SDK features, architectural refactors, or bug fixes ship (even when normative wire schemas do not change). |

> [!IMPORTANT]
> **Wire Schema Constant vs. Package Version:** `odkn.SCHEMA_VERSION` (`usecases/odkn/python/src/odkn/domain/models.py`) MUST remain `"0.3"` while targeting OKF v0.3 wire compatibility (`odkn-verify-result.schema.json` enforces `"const": "0.3"`). Only `usecases/odkn/python/pyproject.toml:version` and `odkn.ODKN_VERSION` advance with `odkn-py-vX.Y.Z` releases, and `@pytest.mark.arch` + `release-tags.yml` enforce exact equality.

**Preparing, auditing, and pushing a Python SDK release (`scripts/release.py`):**

```bash
# 1. On a release/feature branch: bump pyproject.toml + ODKN_VERSION + API_REFERENCE.md
cd usecases/odkn/python
.venv/bin/python scripts/release.py prepare --version 0.5.0
.venv/bin/python scripts/release.py verify-dist --no-isolation

# 2. After PR merges into main: create & push annotated tag -> triggers GitHub Release (& PyPI)
git checkout main && git pull --ff-only origin main
python3 usecases/odkn/python/scripts/release.py tag --target py --push
```

### 3.1 PyPI & TestPyPI Trusted Publishing (Zero API Tokens)

`.github/workflows/release-tags.yml` publishes `odkn` (`wheel` + `sdist` + **PEP 740 cryptographic attestations**) via GitHub OIDC Trusted Publishing (`pypa/gh-action-pypi-publish@release/v1`):

1. Register a **Pending Trusted Publisher** at `https://pypi.org/manage/account/publishing/` (and optionally `https://test.pypi.org/manage/account/publishing/`):
   - **PyPI Project Name:** `odkn`
   - **Owner:** `andres-chirinos`
   - **Repository:** `odkn`
   - **Workflow Name:** `release-tags.yml`
   - **Environment Name:** `pypi` *(or `testpypi` for TestPyPI)*
2. Set repository variable `ENABLE_PYPI_PUBLISH=true` (`gh variable set ENABLE_PYPI_PUBLISH --body true`) so every pushed `odkn-py-vX.Y.Z` tag publishes automatically after GitHub Release creation — or publish any existing tag on demand via `gh workflow run release-tags.yml -f tag_name=odkn-py-v0.5.0 -f publish_target=pypi`.

---

## 4. Multi-Agent Concurrency Protocol

Multiple autonomous coding and review agents can operate on this repository simultaneously without working-tree corruption or merge thrashing by following four rules:

### 4.1 Physical Isolation via `git worktree`

Never run two concurrent write-capable agents in the same checkout directory. Each agent task MUST use an isolated worktree under `<repo_root>/.worktrees/` (gitignored and automatically registered in `.git/info/exclude`) via [`usecases/odkn/python/scripts/agent_worktree.py`](../usecases/odkn/python/scripts/agent_worktree.py):

```bash
git fetch origin main

# Create an isolated worktree at .worktrees/feat--adapters-parquet from origin/main
python3 usecases/odkn/python/scripts/agent_worktree.py create feat/adapters-parquet --base origin/main

# Inspect active agent worktrees
python3 usecases/odkn/python/scripts/agent_worktree.py list --json

# Remove a clean worktree after its PR merges
python3 usecases/odkn/python/scripts/agent_worktree.py remove feat/adapters-parquet
```

> [!TIP]
> **Avoiding Cross-Worktree Editable `.venv` Poisoning:** Do **not** run `pip install -e .` from inside a linked `.worktrees/<slug>` into a shared `<repo_root>/usecases/odkn/python/.venv` (which overwrites `_odkn.pth` for all sibling worktrees). Instead, either create a per-worktree `.venv` or invoke the shared `.venv/bin/python` with `PYTHONPATH=src` (`PYTHONPATH=src /path/to/.venv/bin/python -m pytest`).

### 4.2 Inspecting Open PR Boundaries

Before claiming a task, agents and contributors SHOULD inspect open and draft PR file boundaries via GitHub CLI (`gh`) to avoid overlapping edits on the same module:

```bash
gh pr list --state open --json number,headRefName,isDraft,files
```

Prefer partitioning parallel work along hexagonal boundaries (`usecases/odkn/python/src/odkn/{domain,application,adapters,entrypoints}/` and `usecases/odkn/{conformance,samples}/`).

### 4.3 Shared-File Rebasing & Deterministic Regeneration

Generated or shared index files (`usecases/odkn/python/API_REFERENCE.md`, `usecases/odkn/python/pyproject.toml`, `usecases/odkn/python/src/odkn/__init__.py`) MUST be synchronized right before marking a Draft PR Ready for Review:

```bash
git fetch origin main
git rebase origin/main
cd usecases/odkn/python && PYTHONPATH=src python3 scripts/generate_reference.py
git add API_REFERENCE.md && git commit --amend --no-edit  # if API_REFERENCE.md changed
git push --force-with-lease
```

### 4.4 Independent Zero-Context Review Gate

Before merging a PR into `main`, run independent zero-context review agents (inspecting `gh pr diff <N>` without author conversation bias) alongside human maintainer review, resolving all P0/P1 findings prior to `--no-ff` merge.

---

## 5. Environment Setup & Verification Gates

### 5.1 One-Time Local Setup (`usecases/odkn/python/`)

```bash
cd usecases/odkn/python
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
```

*(For root `reference-agent` tests outside `usecases/odkn/`, follow root [`README.md`](../README.md).)*

### 5.2 Required Verification Gates (`.github/workflows/ci-odkn.yml`)

Every Pull Request targeting `main` MUST pass all verification gates:

```bash
cd usecases/odkn/python

# 1. Full CI suite + Hypothesis properties + >= 90% overall branch coverage + zero .hypothesis/ dir
ODKN_REQUIRE_HYPOTHESIS=1 HYPOTHESIS_PROFILE=ci PYTHONPATH=src .venv/bin/python -m pytest --cov=odkn --cov-branch --cov-fail-under=90 -v
test ! -d .hypothesis

# 2. Core domain/ + application/ >= 95% branch coverage
.venv/bin/python -m coverage report --include="**/odkn/domain/*,**/odkn/application/*" --fail-under=95

# 3. Static analysis & deterministic API_REFERENCE.md sync check
.venv/bin/python -m ruff check src tests scripts
PYTHONPATH=src .venv/bin/python scripts/generate_reference.py --check
```

*(CI additionally runs an air-gapped job without `hypothesis` installed to verify clean skipping of `tests/property/` and fail-closed exit code `4` when `ODKN_REQUIRE_HYPOTHESIS=1`.)*
