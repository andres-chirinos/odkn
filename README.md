# Open Knowledge Format (OKF)

### 📖 [Read the Open Knowledge Format v0.3 specification → SPEC.md](SPEC.md)

> **This repository is primarily about the [Open Knowledge Format
> (OKF)](SPEC.md).**
>
> OKF is a **universal, vendor-neutral format** for representing knowledge
> as plain markdown files with YAML frontmatter. It is **not tied to any
> particular agent, framework, model provider, or serving system**. The
> goal is simple:
>
> - **Anyone can produce** OKF — humans authoring by hand, agents built on
>   any framework (Google ADK, LangChain, custom), export pipelines from
>   existing catalogs (Dataplex, Unity Catalog, Collibra, …), or scripts
>   walking a database.
> - **Anyone can serve and consume** OKF — a static file server, a
>   knowledge-management UI (Obsidian, Notion, MkDocs), an LLM loading
>   files into context, a search index, or a graph viewer like the one
>   bundled in this repo.
>
> The agent below is a **proof of concept** demonstrating *one* way to
> produce OKF bundles automatically. The format itself is the
> contribution; this agent and the visualizer exist to make the format
> tangible at both ends — production and consumption.
>
> **See OKF in practice** — ready-to-browse bundles checked into
> [`bundles/`](bundles/). The first three were produced by this agent; Acme
> Retail is hand-written and shows attested computations:
>
> - [`bundles/ga4/`](bundles/ga4/) — GA4 e-commerce dataset
>   ([viz.html](bundles/ga4/viz.html))
> - [`bundles/stackoverflow/`](bundles/stackoverflow/) — Stack Overflow
>   public dataset ([viz.html](bundles/stackoverflow/viz.html))
> - [`bundles/crypto_bitcoin/`](bundles/crypto_bitcoin/) — Bitcoin
>   blocks/transactions ([viz.html](bundles/crypto_bitcoin/viz.html))
> - [`bundles/acme_retail/`](bundles/acme_retail/) — Acme Retail finance
>   metrics with attested computations
>   ([viz.html](bundles/acme_retail/viz.html))
>
> **Use OKF with other standards** — use cases show how OKF pairs with
> an existing standard. See [Use cases](#use-cases).

## Why OKF?

OKF represents catalog knowledge as plain markdown files with YAML
frontmatter, organized in a directory hierarchy. That choice unlocks a few
properties that are hard to get from a service-owned metadata store:

- **Human- and agent-readable.** No SDK or query language stands between a
  reader and the content. An engineer can `cat` a concept; an LLM can ingest
  it verbatim into context.
- **Version-controllable out of the box.** Bundles live in git. Pull
  requests, line-by-line diffs, blame, and review workflows just work —
  knowledge curation becomes a normal software-engineering activity.
- **Portable and lock-in free.** A bundle is a directory. Ship it as a
  tarball, host it in any repo, mount it from any filesystem, or sync it to
  any system that speaks files. No proprietary API stands between you and
  your metadata.
- **Mixes structured and unstructured data deliberately.** Use frontmatter
  for the few fields you want to query, filter, or index on (`type`,
  `resource`, `tags`, `generated`, `status`); use the markdown body for the
  prose, schemas, and example queries that LLMs and humans actually read.
- **Trust, provenance, and freshness are first-class.** OKF puts queryable
  signals in frontmatter — where a concept came from (`sources` with per-source
  credibility signals), who produced and confirmed it (`generated`, `verified`,
  from which consumers derive a trust tier), and whether it is still current
  (`status`, `stale_after`) — so an agent-maintained corpus stays trustable
  without any bespoke runtime.
- **Numbers can be attested.** An `Attested Computation` concept carries the
  sanctioned computation, its typed parameters, and a deterministic attester,
  so a consumer can check that an agent ran the approved query rather than
  one it wrote itself.
- **Minimally opinionated, freely extensible.** A small set of required
  keys ensures interoperability, but bundles can carry arbitrary extra
  frontmatter keys and arbitrary body sections without breaking
  consumers.
- **Composes with existing tooling.** Many knowledge tools — Notion,
  Obsidian, MkDocs, Hugo, Jekyll — already speak markdown plus YAML
  frontmatter, so bundles can be browsed, edited, or rendered without
  custom UI.
- **Progressive disclosure built in.** Auto-generated `index.md` files
  let an agent or human navigate the hierarchy one level at a time
  instead of loading the entire bundle into context.
- **Graph-shaped, not just tree-shaped.** Concepts link to each other via
  normal markdown links, expressing relationships richer than the
  parent/child implied by the directory layout.

The net effect is that reference agents, consumption agents, and humans
collaborate on the same artifacts in the same way they already collaborate
on source code.

## Use cases

OKF is deliberately minimal. It refers to domain standards such as Avro,
Protobuf, or OpenAPI rather than absorbing them. When your organization
already has an artifact in another standard — a schema, a contract, a
semantic model — a use case shows what the OKF concept next to it should
say, and how an agent should use the two together. Each one explains:

- **Where the boundary sits:** what belongs in the other standard and what
  belongs in OKF.
- **How to link the two:** which frontmatter and link conventions point
  from a concept into the other artifact.
- **What an agent should do** with the combination.
- **A complete worked example** you can copy.

Use cases are layered on the core spec, not part of it. A bundle that
ignores them is still a conformant OKF bundle. When a convention proves
itself across several use cases, it can be proposed for the core spec.

Each use case has its own folder, named `usecases/<usecase>/`. The guide
is a `.md` file in that folder, and any sample bundles or artifacts sit
next to it.

**Propose a use case.** If you pair OKF with a standard, open a pull
request that adds a folder under `usecases/` with a `.md` file in it. A
rough first draft is welcome; we'll refine it together in review.

## Install

```
python3.13 -m venv .venv
.venv/bin/pip install --index-url https://pypi.org/simple/ -e .[dev]
```

## Credentials

- BigQuery: `gcloud auth application-default login` plus a project for billing
  (`gcloud config set project <id>`). Public datasets are readable, but the
  caller's project is billed for query bytes.
- Gemini: set `GEMINI_API_KEY` (AI Studio) **or** use Vertex AI by setting
  `GOOGLE_GENAI_USE_VERTEXAI=true`, `GOOGLE_CLOUD_PROJECT=<id>`, and
  `GOOGLE_CLOUD_LOCATION=<region>`.

## How the reference agent works

The reference agent runs in two passes. The **BQ pass** writes one OKF
doc per concept the source advertises, using BigQuery metadata alone.
The **web pass** then runs the LLM as its own crawler: it receives a
list of seed URLs (provided via `--web-seed` or `--web-seed-file`),
fetches the seeds via the `fetch_url` tool, and decides which outbound
links are worth following based on whether they look like authoritative
documentation for the existing concepts. For each page it fetches, the
agent chooses to (a) enrich one or more existing concept docs, (b) mint
a standalone `references/<slug>` doc, or (c) skip. A hard
`--web-max-pages` cap and a same-domain allowed-hosts filter
(configurable via `--web-allowed-host`) are enforced inside the tool,
so the agent cannot overrun. Use `--no-web` to skip the web pass.

## Run

Minimum invocation — point at a BigQuery dataset and a bundle output
directory. Seeds for the web pass are explicit; omit them (or pass
`--no-web`) to run BQ-only:

```
.venv/bin/python -m reference_agent enrich \
    --source bq \
    --dataset <project>.<dataset> \
    --web-seed-file <path/to/seeds.txt> \
    --out ./bundles/<name>
```

Iterate on a single concept by adding `--concept <type>/<name>` (e.g.
`--concept tables/events_`); repeatable.

## Samples

Each sample pairs a **recipe** (`samples/<name>/`, with the seed URLs and
exact `enrich` command) with the **produced bundle** (`bundles/<name>/`)
that the recipe generated. Open the recipe to reproduce; open the bundle
to browse the result directly.

- **GA4 Google Merchandise Store** — public e-commerce dataset, seeded
  with canonical GA4 BigQuery Export documentation URLs.
  · [recipe](samples/ga4_merch_store/README.md)
  · [bundle](bundles/ga4/)
  · [viz.html](bundles/ga4/viz.html)
- **Stack Overflow** — public dataset (mirror of the Stack Exchange Data
  Dump), seeded with the community's canonical schema references.
  Exercises multi-concept enrichment from cross-cutting docs pages.
  · [recipe](samples/stackoverflow/README.md)
  · [bundle](bundles/stackoverflow/)
  · [viz.html](bundles/stackoverflow/viz.html)
- **Bitcoin (crypto)** — public dataset (blocks, transactions, inputs,
  outputs) from the `bitcoin-etl` pipeline. Exercises cross-table
  foreign-key relationships in prose.
  · [recipe](samples/crypto_bitcoin/README.md)
  · [bundle](bundles/crypto_bitcoin/)
  · [viz.html](bundles/crypto_bitcoin/viz.html)

## Visualize

The `visualize` subcommand renders any OKF bundle as a **self-contained
interactive HTML file** — one file, no backend, no install on the
viewing side. Open it in any modern browser, share it as an artifact,
host it on a static file server, or commit it next to the bundle (as
this repo does).

The viewer is itself a proof-of-concept *consumer* of OKF, mirroring
the way the reference agent is a proof-of-concept *producer*. OKF
bundles can be consumed by anything that reads markdown; this is just
one shape.

### What it shows

- A **force-directed graph** of every concept in the bundle, with
  colored nodes by type (datasets, tables, references, …) and directed
  edges drawn from each cross-link in the markdown bodies.
- A **detail panel** for the selected concept showing its frontmatter
  (description, resource link, tags) and its rendered markdown body —
  with internal links (relative, or `/`-rooted at the bundle root) rewired
  to navigate within the viewer instead of following the path.
- A **"Cited by" backlinks** list under each concept (computed from the
  reverse of the link graph).
- A **search box** (matches title, concept id, and tags), a **type
  filter**, and switchable graph layouts (cose / concentric /
  breadth-first / circle / grid).

### Generate

```
.venv/bin/python -m reference_agent visualize --bundle ./bundles/<name>
```

That writes `bundles/<name>/viz.html`. Flags:

| Flag           | Default                | Description                                 |
|----------------|------------------------|---------------------------------------------|
| `--bundle`     | *(required)*           | Bundle root directory.                      |
| `--out`        | `<bundle>/viz.html`    | Output HTML path.                           |
| `--name`       | bundle directory name  | Display name shown in the viewer header.    |

Example, writing the output somewhere else and overriding the header:

```
.venv/bin/python -m reference_agent visualize \
    --bundle ./bundles/crypto_bitcoin \
    --out /tmp/btc.html \
    --name "Bitcoin OKF"
```

### How it's built

The HTML embeds the bundle as a JSON blob and uses
[Cytoscape.js](https://js.cytoscape.org/) for the graph and
[marked](https://marked.js.org/) for in-browser markdown rendering,
both loaded from a CDN. No data leaves the page; the bundle is parsed
once at generation time and serialized into the file.

## Agent skills

The [`skills/`](skills/) directory holds two [Agent Skills](https://agentskills.io)
that teach coding agents to work with OKF:

- [`okf-generate`](skills/okf-generate/SKILL.md) writes, updates, or migrates an OKF
  bundle from sources that the agent can read, and validates the result with
  [`scripts/validate.py`](skills/okf-generate/scripts/validate.py).
- [`okf-consume`](skills/okf-consume/SKILL.md) answers questions from a bundle
  and reports the trust tier, freshness, and attestation status of each concept
  that the answer uses.

Install the skills as a plugin in Claude Code, Codex, or Antigravity:

| Tool | Install |
|---|---|
| Claude Code | `/plugin marketplace add open-knowledge-format/open-knowledge-format`, then `/plugin install okf@open-knowledge-format` |
| Codex CLI | `codex plugin marketplace add open-knowledge-format/open-knowledge-format`, then `codex plugin add okf@open-knowledge-format` |
| Antigravity CLI 1.3.2 or later | `agy plugin install https://github.com/open-knowledge-format/open-knowledge-format` |

A tool without plugin support can load a skill from its skills directory. Copy
a folder from `skills/` to `~/.agents/skills/` for the Codex IDE extension, or
to `~/.gemini/config/skills/` for the Antigravity app and IDE.

## Tests

```
.venv/bin/pytest
```

---

## Subdirectories & System Boundaries

- `bundles`: [./bundles/README.md](./bundles/README.md) - Shipped OKF bundles, including `acme_retail` and its deterministic BigQuery receipt attester (`sql_equality.py`).
- `skills`: [./skills/README.md](./skills/README.md) - Agent skills (`okf-consume`, `okf-generate`, `odkn-consume`) pairing `SKILL.md` rules with standalone Python CLI tools (`scan.py`, `validate.py`).
- `src`: [./src/README.md](./src/README.md) - `reference_agent` Python package implementing bundle primitives, BigQuery and web sources, ADK tools, two-pass enrichment orchestration, and HTML graph visualization.
- `usecases`: [./usecases/README.md](./usecases/README.md) - Domain profiles layered on OKF v0.3, including the ODKN v0.3 normative specification, JSON schemas, conformance fixtures, `lapaz_movilidad` sample bundle, and native Python `odkn` SDK/CLI/MCP server (`./usecases/odkn/python/src/odkn/README.md`).

## Global Invariants

- Every concept `.md` file requires YAML mapping frontmatter with a non-empty string `type`, and duplicate YAML keys are rejected (`document.py:REQUIRED_FRONTMATTER_KEYS`, `validate.py:_Loader`, `scan.py:read_frontmatter`, `okf.py:_StrictYAML12Loader`).
- Timestamps use RFC 3339 `YYYY-MM-DD` or offset-aware date-time strings and are preserved without PyYAML implicit `datetime` conversion (`document.py:_Loader`, `document.py:parse_timestamp`, `validate.py:_Loader`, `scan.py:_Loader`, `okf.py:_StrictYAML12Loader`).
- Trust tiers (`unverified`, `machine-confirmed`, `human-reviewed`) are derived exclusively from `verified` events whose `at` is at or after `generated.at` (`document.py:trust_tier`, `scan.py:describe`).
- Bundle path resolution, link traversal, and visualization rewriting enforce strict bundle-root containment and exclude `index.md` / `log.md` from concept sets (`validate.py:Checker.inside`, `scan.py:Bundle.inside`, `generator.py:_walk_concepts`, `viz.js:resolveTarget`, `okf.py:BundleFS._safe_path`, `okf.py:walk_concepts`).
- Deterministic attestation compares canonicalized SQL and first-cell result values without network or LLM calls, refusing display when `verdict["ok"]` is `False` (`sql_equality.py:attest`).
- ODKN v0.3 verification enforces role-scoped offline Ed25519 DSSE signatures, FIRST TLP 2.0 ceiling/tag rules (forbidding `TLP:RED` in Git), non-authoritative governance hints (`authoritative: false`), and fail-closed / uniform-error MCP serving (`attestation.py:verify_bundle_fs`, `validator.py:_validate_tlp_and_visibility`, `verifier.py:BundleVerifier`, `mcp_server.py:MCPServer`).

## Global Side Effects

- Reads and writes `.md` concepts, `index.md` files, and standalone `viz.html` outputs under target bundle directories (`bundle_tools.py`, `index.py:regenerate_indexes`, `generator.py:generate_visualization`, `validate.py`, `scan.py`).
- Performs outbound BigQuery API queries (`bigquery.py`), Gemini model requests (`synthesizer.py`, `runner.py`), and bounded HTTP HTML fetches (`fetcher.py`, `web_tools.py`).
- Mutates module-level `ToolContext` and `WebState` globals during agent runs (`context.py:set_context`, `context.py:set_web_state`) and writes CLI/MCP output and diagnostics to `stdout` and `stderr` (`cli.py:main`, `validate.py:main`, `scan.py:main`, `mcp_server.py:MCPServer.serve_stdio`).
- ODKN tooling writes `.sig.json` DSSE envelopes under `.odkn/attestations/`, packages `.tar.gz` bundles with `.odkn/manifest.json`, and reads local node trust config (`~/.config/odkn/trust_providers.yaml`) strictly offline (`attestation.py`, `packager.py`).

## System Verification

- Run (root `reference_agent` & skills suite): `pytest`
- Run (ODKN Python suite, from `usecases/odkn/python`): `pytest`
