# Viewer

## Overview
Generates a single self-contained HTML graph visualization from an OKF bundle on disk by parsing concept documents, extracting intra-bundle Markdown links, and embedding static CSS/JS assets.

## Interface
- `generate_visualization(bundle_root: Path, out_path: Path, *, bundle_name: str | None = None) -> dict[str, int]` `[__init__.py:generate_visualization]` `[generator.py:generate_visualization]` - Walks `bundle_root` and writes the standalone HTML file to `out_path`, returning `{'concepts', 'edges', 'bytes'}`.
- `Concept` `[generator.py:Concept]` - Dataclass representing a parsed concept and its Cytoscape node serialization via `Concept.to_node()` `[generator.py:Concept.to_node]`.
- Subdirectories: [./static/README.md](./static/README.md) - Browser-side Cytoscape graph and detail-pane script (`viz.js`).

## Invariants
- Raises `FileNotFoundError` if `bundle_root` is not an existing directory `[generator.py:generate_visualization]`.
- Reserved filenames `index.md` (`_INDEX_NAME`) and `log.md` (`_LOG_NAME`) are excluded from concepts `[generator.py:_walk_concepts]`.
- Malformed concept files raising `OKFDocumentError` are skipped during walking `[generator.py:_walk_concepts]`.
- Self-loops (`target == c.id`), unresolved targets (`target not in ids`), and duplicate `(source, target)` pairs are omitted from graph edges `[generator.py:_build_graph]`.
- Expects `templates/viz.html`, `static/viz.css`, and `static/viz.js` containing `/*__VIZ_CSS__*/`, `/*__VIZ_JS__*/`, `__BUNDLE_NAME__`, and `__BUNDLE_DATA__` placeholders `[generator.py:generate_visualization]` `[generator.py:_load_template]` `[generator.py:_load_asset]`.

## Side Effects
- Reads `.md` files recursively from `bundle_root` and static/template assets from package subdirectories `[generator.py:_walk_concepts]` `[generator.py:_load_template]` `[generator.py:_load_asset]`.
- Creates `out_path.parent` directories and writes the rendered HTML file to `out_path` `[generator.py:generate_visualization]`.

## Verification
- Run: `pytest`
