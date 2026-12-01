# Viewer Static Assets

## Overview
Browser-side Cytoscape.js graph rendering, search/type filtering, backlink navigation, and Markdown concept detail viewer for self-contained OKF bundle visualizations.

## Interface
- `window.BUNDLE`, `window.BUNDLE_NAME` `[viz.js:bundle]` `[viz.js:bundleName]` - Global bundle graph payload and display title injected by the viewer HTML template.
- `showDetail(conceptId)` `[viz.js:showDetail]` - Populates the detail pane (badges, provenance, sources, rendered markdown body, backlinks) and centers the graph on the selected node.
- `clearSelection()` `[viz.js:clearSelection]` - Clears graph selection and restores the empty detail state.
- `resolveTarget(href, fromId)` `[viz.js:resolveTarget]` - Resolves bundle-root (`/`) and relative `.md` links to OKF concept IDs per OKF v0.3 §6.
- `rewriteInternalLinks(root, fromId)` `[viz.js:rewriteInternalLinks]` - Binds internal concept link clicks to `showDetail` and marks external links `target="_blank" rel="noopener"`.
- `makeBadge(text, cls)`, `formatActorEvent(event)` `[viz.js:makeBadge]` `[viz.js:formatActorEvent]` - Format status, trust-tier, staleness badges, and actor timestamps.

## Invariants
- `window.BUNDLE` (`nodes`, `edges`, `bodies`, `types`), `window.BUNDLE_NAME`, `cytoscape`, and `marked` must be defined before the IIFE executes `[viz.js:bundle]` `[viz.js:cy]` `[viz.js:showDetail]`.
- Required DOM IDs (`#bundle-name`, `#filter-type`, `#graph`, `#layout`, `#reset`, `#search`, `#detail-empty`, `#detail-content`, `#detail-type`, `#detail-title`, `#detail-id`, `#detail-description`, `#detail-resource`, `#detail-tags`, `#detail-badges`, `#detail-generated`, `#detail-verified`, `#detail-sources`, `#detail-body`, `#detail-backlinks`, `#backlinks-list`) must exist `[viz.js:showDetail]` `[viz.js:clearSelection]`.
- `resolveTarget` ignores URLs with explicit schemes or non-`.md` targets and rejects `..` traversal above the bundle root `[viz.js:resolveTarget]`.

## Side Effects
- Mutates `document.title`, DOM node contents/visibility, and Cytoscape selection/viewport state `[viz.js:showDetail]` `[viz.js:clearSelection]`.
- Registers DOM and Cytoscape event listeners (`tap`, `change`, `click`, `input`) `[viz.js:cy]` `[viz.js:rewriteInternalLinks]`.

## Verification
- Run: `pytest`
