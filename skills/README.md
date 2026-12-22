# skills

## Overview
Collection of agent skills for consuming and authoring Open Knowledge Format (OKF) v0.3 knowledge bundles, pairing skill instructions (`SKILL.md`) with standalone Python CLI utilities for frontmatter scanning and conformance validation.

## Subdirectories & Boundaries
- `okf-consume`: [./okf-consume/README.md](./okf-consume/README.md) - Read-only Q&A skill and frontmatter scanner (`scan.py`) reporting trust tiers, status, freshness, and attested computation results.
- `okf-generate`: [./okf-generate/README.md](./okf-generate/README.md) - Bundle authoring, migration, and conformance validation skill (`validate.py`) enforcing provenance and OKF v0.3 rules.
- `odkn-consume`: [./odkn-consume/SKILL.md](./odkn-consume/SKILL.md) - Read-only skill guide for consuming ODKN v0.3 bundles over OKF v0.3 (trust signals, `--min-trust` profiles, governance hints, and TLP 2.0 isolation).
- `odkn-generate`: [./odkn-generate/SKILL.md](./odkn-generate/SKILL.md) - Authoring and curation skill for self-descriptive, interlinked ODKN v0.4 bundles over OKF v0.3 across multi-format resources (Contract-First DRY linking, standalone XKOS crosswalks, Plane 2/TLP 2.0 discipline, dual strict validation, and tiered human sign-off).
