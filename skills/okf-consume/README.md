# okf-consume

## Overview
Read-only skill package for answering questions from an Open Knowledge Format (OKF) v0.3 bundle while reporting provenance, trust tier (`unverified`, `machine-confirmed`, `human-reviewed`), lifecycle status, freshness, conflict resolution, and Attested Computation attestation gates.

## Subdirectories & Boundaries
- `scripts`: [./scripts/README.md](./scripts/README.md) - CLI concept scanner (`scan.py`) that extracts frontmatter metadata, trust tiers, status, and staleness.
- Skill Specification: [./SKILL.md](./SKILL.md) - Behavioral rules and read-only bundle consumption and attested computation workflow.
