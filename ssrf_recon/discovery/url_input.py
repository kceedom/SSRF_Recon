"""Load a flat URL list from any upstream source: gau, waybackurls, katana,
a manual list, or output already filtered by another tool. This is the
lowest-common-denominator input path so the rest of the pipeline never
depends on how the URLs were originally found.
"""
from __future__ import annotations

from pathlib import Path

from ssrf_recon.output import DiscoveredURL


def load_url_list(path: Path) -> list[DiscoveredURL]:
    urls: list[DiscoveredURL] = []
    seen: set[str] = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            url = line.strip()
            if not url or url.startswith("#") or url in seen:
                continue
            seen.add(url)
            urls.append(DiscoveredURL(url=url, source="url_list"))
    return urls
