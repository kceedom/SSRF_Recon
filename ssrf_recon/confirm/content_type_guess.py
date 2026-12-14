"""Content-type-matching for OOB responses -- replicates the real,
documented value of teknogeek/ssrf-sheriff (github.com/teknogeek/ssrf-sheriff):
some SSRF sinks only treat a fetch as "successful" if the response looks
like what they expected (an image-preview sink wants real image bytes, a
JSON-consuming client wants real JSON) -- a plain-text OOB hit can get
silently discarded by that kind of sink before anything we'd notice
happens, which would make a real SSRF look like a clean negative.

Unlike ssrf-sheriff (which picks the response shape from the REQUESTED
URL's file extension, since it's a long-lived self-hosted listener that
sees the real request), we create a brand-new OOB instance per candidate
BEFORE any request arrives, so there's nothing to read the extension from.
Instead this guesses from what we already know about the candidate: its
param_name and target URL.

Verified 2026-12-14, before building this, not assumed: tested whether
httpworkbench's raw-response API could carry real binary image bytes
(PNG/JPEG) -- it cannot. httpworkbench's `raw` field is a plain JSON
string; any byte above 127 (every real image format is full of them,
starting with PNG's own 0x89 magic byte) gets silently re-encoded in
transit and comes back corrupted. Confirmed with a live test instance:
sent bytes = 89504e470d0a1a0aff007f80, received = c289504e470d0a1a0ac3bf007fc280
-- every byte >=0x80 turned into two different bytes. httpworkbench's own
docs confirm there's no base64/binary alternative to this field. So this
module only covers the TEXT-shaped content types (json/xml/html/csv/plain)
-- real images are a dead end on this backend, not a missing feature,
and that's recorded here rather than silently dropped.
"""
from __future__ import annotations

import json as json_module

KEYWORD_CONTENT_TYPES: dict[str, list[str]] = {
    "application/json": ["json", "api", "callback", "webhook", "payload"],
    "application/xml": ["xml", "soap", "rss", "feed"],
    "text/csv": ["csv", "export"],
    "text/html": ["html", "preview", "render", "embed", "iframe"],
}

DEFAULT_CONTENT_TYPE = "text/plain"


def guess_content_type(param_name: str, url: str) -> str:
    """Looks for a keyword hint in the candidate's param name or target
    URL; falls back to text/plain (the pre-existing, unchanged behavior)
    when nothing matches -- we'd rather under-guess than confidently pick
    the wrong shape for a genuinely ambiguous candidate."""
    haystack = f"{param_name} {url}".lower()
    for content_type, keywords in KEYWORD_CONTENT_TYPES.items():
        if any(kw in haystack for kw in keywords):
            return content_type
    return DEFAULT_CONTENT_TYPE


def build_response_body(content_type: str, token: str) -> str:
    """Build a body that's actually well-formed for content_type, with
    token embedded somewhere a sink parsing that format would preserve --
    not just the right Content-Type header over an unrelated plain string."""
    if content_type == "application/json":
        return json_module.dumps({"token": token})
    if content_type == "application/xml":
        return f"<response><token>{token}</token></response>"
    if content_type == "text/csv":
        return f"token\n{token}\n"
    if content_type == "text/html":
        return f"<html><body>{token}</body></html>"
    return token  # text/plain
