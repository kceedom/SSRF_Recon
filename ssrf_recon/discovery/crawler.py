"""SPA-aware discovery.

A plain <a>/<form> parse only sees what the server rendered into the initial
HTML. Modern apps build almost every real request at runtime from JS, so the
static parse here is a fallback, not the primary path. Five additional
sources, each catching a different class of modern app that the static parse
misses entirely:

  - js_bundle        : regex-scan webpack/vite chunks for fetch/axios/XHR
                       calls and URL-shaped string literals
  - embedded_state   : __NEXT_DATA__ / __NUXT__ / __INITIAL_STATE__ /
                       __APOLLO_STATE__ blobs inlined into the page
  - headless         : Playwright loads the page, clicks around same-origin,
                       and records every real network request JS actually
                       fires — the only way to see calls built from event
                       handlers that never exist as static markup
  - sourcemap        : if a bundle's .map sibling is exposed, pull real
                       (unminified) endpoint/param names out of it
  - websocket        : wss:// connections opened by JS, which a pure-HTTP
                       crawler never sees at all
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from ssrf_recon.output import DiscoveredURL

URL_SHAPE_RE = re.compile(
    r"""(?:https?:)?//[\w.-]+(?:/[\w\-./%]*)?|/[\w][\w\-./%]{2,}""", re.IGNORECASE
)
FETCH_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\.open)\s*\(\s*['"`]([^'"`]+)['"`]""",
)
EMBEDDED_STATE_RE = re.compile(
    r"""(?:window\.)?__(NEXT_DATA__|NUXT__|INITIAL_STATE__|APOLLO_STATE__)__?\s*=\s*(\{.*?\})\s*;?\s*(?:</script>|$)""",
    re.DOTALL,
)
WEBSOCKET_RE = re.compile(r"""new\s+WebSocket\s*\(\s*['"`]([^'"`]+)['"`]|wss?://[\w.\-:/%]+""")


def _same_origin(base: str, candidate: str) -> bool:
    b, c = urlparse(base), urlparse(candidate)
    return (not c.netloc) or (b.netloc == c.netloc)


def static_crawl(client: httpx.Client, start_url: str) -> tuple[list[DiscoveredURL], str, list[str]]:
    """Parse raw HTML for <a href> / <form action>. Returns (urls, html_text, script_srcs)."""
    resp = client.get(start_url, follow_redirects=True)
    html = resp.text
    soup = BeautifulSoup(html, "html.parser")

    urls: list[DiscoveredURL] = []
    for a in soup.find_all("a", href=True):
        href = urljoin(start_url, a["href"])
        if _same_origin(start_url, href):
            urls.append(DiscoveredURL(url=href, source="static_html"))

    for form in soup.find_all("form"):
        action = urljoin(start_url, form.get("action", start_url))
        method = (form.get("method") or "GET").upper()
        body_parts = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if name:
                body_parts.append(f"{name}={inp.get('value', '')}")
        urls.append(
            DiscoveredURL(
                url=action,
                method=method,
                source="static_html",
                body="&".join(body_parts) if method == "POST" else None,
                content_type="application/x-www-form-urlencoded" if method == "POST" else None,
            )
        )

    script_srcs = [urljoin(start_url, s["src"]) for s in soup.find_all("script", src=True)]
    return urls, html, script_srcs


def scan_js_bundles(client: httpx.Client, script_urls: list[str]) -> list[DiscoveredURL]:
    """Pull candidate endpoint strings out of compiled JS, and flag any
    sibling .map file worth harvesting for real (unminified) names."""
    found: list[DiscoveredURL] = []
    for src in script_urls:
        try:
            resp = client.get(src, follow_redirects=True)
        except httpx.HTTPError:
            continue
        if resp.status_code != 200:
            continue
        body = resp.text

        for m in FETCH_CALL_RE.finditer(body):
            candidate = m.group(1)
            if URL_SHAPE_RE.fullmatch(candidate) or candidate.startswith(("/", "http")):
                found.append(DiscoveredURL(url=urljoin(src, candidate), source="js_bundle"))

        found.extend(scan_sourcemap(client, src))

    return found


def scan_sourcemap(client: httpx.Client, bundle_url: str) -> list[DiscoveredURL]:
    map_url = bundle_url + ".map"
    try:
        resp = client.get(map_url, follow_redirects=True)
    except httpx.HTTPError:
        return []
    if resp.status_code != 200:
        return []
    found: list[DiscoveredURL] = []
    try:
        data = resp.json()
    except ValueError:
        return []
    for source_text in data.get("sourcesContent", []) or []:
        if not source_text:
            continue
        for m in FETCH_CALL_RE.finditer(source_text):
            candidate = m.group(1)
            if candidate.startswith(("/", "http")):
                found.append(DiscoveredURL(url=urljoin(bundle_url, candidate), source="sourcemap"))
    return found


def extract_embedded_state(html: str, page_url: str) -> list[DiscoveredURL]:
    """Walk __NEXT_DATA__ / __NUXT__ / __INITIAL_STATE__ / __APOLLO_STATE__
    blobs for any string value shaped like a URL or absolute path — these
    are real endpoints the framework already called server-side and inlined,
    often never visible anywhere else in the page or its JS."""
    found: list[DiscoveredURL] = []

    def walk(value):
        if isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)
        elif isinstance(value, str) and URL_SHAPE_RE.fullmatch(value.strip()):
            found.append(DiscoveredURL(url=urljoin(page_url, value.strip()), source="embedded_state"))

    for m in EMBEDDED_STATE_RE.finditer(html):
        raw_json = m.group(2)
        try:
            parsed = json.loads(raw_json)
        except ValueError:
            continue
        walk(parsed)

    return found


def extract_websocket_urls(html_or_js: str, page_url: str) -> list[DiscoveredURL]:
    found: list[DiscoveredURL] = []
    for m in WEBSOCKET_RE.finditer(html_or_js):
        ws_url = m.group(1) or m.group(0)
        found.append(DiscoveredURL(url=urljoin(page_url, ws_url), method="WS", source="websocket"))
    return found


def headless_crawl(start_url: str, click_depth: int = 1, timeout_ms: int = 15000) -> list[DiscoveredURL]:
    """Load the page in a real browser and record every network request JS
    fires — including requests that only exist because of a click handler
    and were never present as static markup or a literal string in a bundle.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("playwright not installed; `pip install playwright && playwright install chromium`") from exc

    found: list[DiscoveredURL] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()

        def on_request(request):
            if _same_origin(start_url, request.url):
                found.append(
                    DiscoveredURL(
                        url=request.url,
                        method=request.method,
                        source="headless",
                        body=request.post_data,
                        content_type=request.headers.get("content-type"),
                        headers=dict(request.headers),
                    )
                )

        page.on("request", on_request)
        page.goto(start_url, timeout=timeout_ms, wait_until="networkidle")

        if click_depth > 0:
            clickable = page.query_selector_all("a[href], button")
            for el in clickable[:25]:  # bounded — this is discovery, not a full site walk
                try:
                    el.click(timeout=1000)
                    page.wait_for_timeout(300)
                except Exception:
                    continue

        browser.close()

    return found


def introspect_graphql(client: httpx.Client, endpoint_url: str) -> dict | None:
    """Standard introspection query. Returns the schema (for
    matching.positions' GraphQL-variable-aware injection) or None."""
    query = {
        "query": "query IntrospectionQuery { __schema { types { name fields { name args { name type { name kind } } } } } }"
    }
    try:
        resp = client.post(endpoint_url, json=query, timeout=10)
    except httpx.HTTPError:
        return None
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    return data.get("data", {}).get("__schema")


def discover_spa(
    client: httpx.Client,
    start_url: str,
    use_headless: bool = True,
    graphql_endpoints: list[str] | None = None,
) -> list[DiscoveredURL]:
    """Orchestrates every source above into one deduplicated URL set."""
    static_urls, html, script_srcs = static_crawl(client, start_url)
    js_urls = scan_js_bundles(client, script_srcs)
    embedded_urls = extract_embedded_state(html, start_url)
    ws_urls = extract_websocket_urls(html, start_url)
    for src in script_srcs:
        try:
            js_body = client.get(src, follow_redirects=True).text
        except httpx.HTTPError:
            continue
        ws_urls.extend(extract_websocket_urls(js_body, src))

    headless_urls: list[DiscoveredURL] = []
    if use_headless:
        try:
            headless_urls = headless_crawl(start_url)
        except RuntimeError:
            pass  # playwright not installed — degrade gracefully, don't abort the whole run

    all_urls = static_urls + js_urls + embedded_urls + ws_urls + headless_urls

    seen: set[tuple[str, str]] = set()
    deduped: list[DiscoveredURL] = []
    for u in all_urls:
        key = (u.method.upper(), _normalize_url_for_dedup(u.url))
        if key not in seen:
            seen.add(key)
            deduped.append(u)

    return deduped


def _normalize_url_for_dedup(url: str) -> str:
    """Found 2026-12-14: the exact-match (method, url) dedup above missed
    URLs that are the same request in every way that matters to a server
    but differ in bytes -- a trailing slash, query params in a different
    order, or a #fragment (never even sent to the server). Without this,
    the same endpoint reached two different ways produces two candidates
    tested twice with no benefit. Normalizes: drop fragment, lowercase
    scheme+host (case-insensitive per RFC 3986, unlike path/query), sort
    query params, strip one trailing slash from the path (but never from
    a bare "/")."""
    parts = urlparse(url)
    path = parts.path.rstrip("/") or "/"
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunparse((parts.scheme.lower(), parts.netloc.lower(), path, parts.params, query, ""))
