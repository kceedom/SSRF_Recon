"""Name-based matching, recursive — modern APIs nest the interesting field
inside a JSON body (options.webhook.url, config.imageSource), so a flat
top-level param-name check misses most real cases. walk_json_keys() below is
what name_match feeds on for JSON bodies; query-string/form params are
already flat and don't need it.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

_TOKEN_SPLIT_RE = re.compile(r"[_\-.]+|(?<=[a-z0-9])(?=[A-Z])")

SSRF_PARAM_KEYWORDS = [
    "url", "uri", "link", "src", "source", "dest", "destination", "redirect",
    "callback", "webhook", "target", "host", "domain", "path", "proxy",
    "fetch", "load", "import", "feed", "endpoint", "server", "address",
    "file", "image", "img", "avatar", "thumbnail", "preview", "download",
    "upload", "return", "continue", "next", "out", "forward", "to", "site",
    "page", "document", "render", "convert", "ping",
]


def name_matches(param_name: str) -> list[str]:
    """Exact-token match against split snake_case/camelCase/kebab-case
    segments — NOT substring containment. A naive `kw in param_name.lower()`
    check means a 2-letter keyword like "to" matches inside "totally" or
    "history", and "u"/"q" would match almost anything; tokenizing first
    avoids that at the cost of missing keywords smashed together with no
    delimiter at all (e.g. a param literally named "imageurl") — an
    acceptable tradeoff since real param names almost always use some
    delimiter.
    """
    tokens = {t.lower() for t in _TOKEN_SPLIT_RE.split(param_name) if t}
    return [kw for kw in SSRF_PARAM_KEYWORDS if kw in tokens]


def walk_json_keys(obj: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    """Yield (dotted.key.path, value) for every key/value in a nested
    dict/list structure, e.g. {"options": {"webhook": {"url": "..."}}}
    yields ("options.webhook.url", "...") among others."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else k
            yield path, v
            yield from walk_json_keys(v, path)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            path = f"{prefix}[{i}]"
            yield from walk_json_keys(v, path)
