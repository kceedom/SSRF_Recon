"""Value-shape matching, independent of parameter name — decodes first,
then checks shape, because a URL hidden inside what looks like an opaque
base64/url-encoded token is a known real-world SSRF pattern (not
hypothetical: this is exactly how the Evernote #1189367 SSRF hid a file://
URL inside a base64 parameter).
"""
from __future__ import annotations

import base64
import re
from urllib.parse import unquote

ABS_URL_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//[\w.-]+", re.IGNORECASE)
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
PATH_RE = re.compile(r"^/[\w\-./%]{2,}$")
FILE_EXT_RE = re.compile(r"^[\w\-]+\.\w{2,4}$")


def _decode_layers(value: str, max_layers: int = 2) -> list[str]:
    """Return [value, url-decoded, base64-decoded, ...] up to max_layers of
    stacked decoding, stopping as soon as a layer fails to decode cleanly."""
    variants = [value]
    frontier = [value]
    for _ in range(max_layers):
        next_frontier = []
        for v in frontier:
            url_decoded = unquote(v)
            if url_decoded != v and url_decoded not in variants:
                variants.append(url_decoded)
                next_frontier.append(url_decoded)
            try:
                padded = v + "=" * (-len(v) % 4)
                decoded = base64.b64decode(padded, validate=True).decode("utf-8")
                if decoded.isprintable() and decoded not in variants:
                    variants.append(decoded)
                    next_frontier.append(decoded)
            except Exception:
                pass
        frontier = next_frontier
        if not frontier:
            break
    return variants


def value_shape_matches(value: str) -> list[str]:
    if not isinstance(value, str) or not value:
        return []
    reasons: list[str] = []
    for layer_idx, candidate in enumerate(_decode_layers(value)):
        suffix = "" if layer_idx == 0 else ":decoded"
        c = candidate.strip()
        if SCHEME_RE.match(c) or ABS_URL_RE.match(c):
            reasons.append(f"absolute_url{suffix}")
        elif PATH_RE.match(c):
            reasons.append(f"path_shaped{suffix}")
        elif FILE_EXT_RE.match(c):
            reasons.append(f"filename_shaped{suffix}")
    return reasons
