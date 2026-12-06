## Summary

<!-- Concise summary of what changed and why. -->

- **Design / Issue Reference:** <!-- Link to docs/designs/odkn-*.md, #issue, or N/A -->
- **Release Stream:** <!-- odkn-py | odkn-spec | okf-core | none (docs/skills/chore) -->

## Owned Repository Scope

<!-- Check touched areas so reviewers and parallel contributors see the boundary (`gh pr diff --name-only`). -->

- [ ] `SPEC.md`, `src/reference_agent/`, `bundles/`, or `connectors/` (OKF Core & Reference Agent)
- [ ] `usecases/odkn/{README.md,schema,conformance,samples}/` (Normative ODKN Profile & Conformance)
- [ ] `usecases/odkn/python/src/odkn/{domain,application}/` (Hexagonal Core Domain & Use-Case Workflows)
- [ ] `usecases/odkn/python/src/odkn/{adapters,entrypoints,_wiring.py}/` (Adapters, CLI/MCP/Client, Wiring)
- [ ] `usecases/odkn/python/{tests,scripts,pyproject.toml,API_REFERENCE.md}` (Tests, Tooling, Packaging, Reference)
- [ ] `docs/`, `skills/`, or `.github/` (Design RFCs, Agent Skills, CI/Governance)

## Security, Privacy & Semantic Review Checklist

<!-- Automated CI enforces tests, 90%/95% coverage, ruff, SPEC.md protection, and API_REFERENCE.md sync. Verify human/semantic invariants below: -->

- [ ] **Trust & Anti-Oracle Semantics:** Fail-closed verification, session-wide MCP uniform error masking, and FIRST TLP 2.0 lattice rules remain intact (see [`usecases/odkn/GLOSSARY.md`](usecases/odkn/GLOSSARY.md) and [`usecases/odkn/STANDARDS_PROCESS.md`](usecases/odkn/STANDARDS_PROCESS.md)).
- [ ] **Input Safety & Dependencies:** IPI/PII/size bounds hold on untrusted inputs, and runtime `[project].dependencies` only change with explicit design approval.
- [ ] **Independent Review:** Reviewed with zero-context subagent or peer maintainer review prior to `--no-ff` merge.
