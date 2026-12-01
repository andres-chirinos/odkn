# Web

## Overview
HTTP HTML fetcher and Markdown converter used by web-ingestion tools to retrieve documentation pages, extract outbound links, and bound markdown payload size.

## Interface
- `FetchError` `[fetcher.py:FetchError]` - Exception raised on HTTP/transport failures or non-HTML responses.
- `Page(url, title, markdown, links)` `[fetcher.py:Page]` - Frozen dataclass holding fetched page metadata, ATX markdown, and deduplicated absolute HTTP/HTTPS links.
- `fetch_and_parse(url: str, *, timeout: float = 10.0) -> Page` `[fetcher.py:fetch_and_parse]` - Fetches an HTML document and parses title, links, and truncated markdown.

## Invariants
- Raises `FetchError` if `urlopen` fails or the `Content-Type` header does not contain `"html"` `[fetcher.py:fetch_and_parse]`.
- Outbound links are resolved against `final_url`, stripped of URL fragments (`urldefrag`), filtered to `http`/`https`/relative schemes, and deduplicated in discovery order `[fetcher.py:_extract_links]`.
- Converted ATX markdown is truncated to `_MAX_MARKDOWN_BYTES` (40 KiB) with a `"\n\n[...truncated...]"` suffix `[fetcher.py:_MAX_MARKDOWN_BYTES]` `[fetcher.py:_truncate]`.

## Side Effects
- Performs outbound HTTP GET requests via `urllib.request.urlopen` with custom `_USER_AGENT` `[fetcher.py:fetch_and_parse]` `[fetcher.py:_USER_AGENT]`.

## Verification
- Run: `pytest`
