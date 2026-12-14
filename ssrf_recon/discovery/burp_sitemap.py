"""Parse a Burp Suite sitemap XML export (Target > Site map > right-click > Save
selected items) into DiscoveredURL records, including the full request body
for POST entries so matching/positions.py can inject into it later.
"""
from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from pathlib import Path

from ssrf_recon.output import DiscoveredURL


def _decode(el: ET.Element | None) -> str:
    if el is None or el.text is None:
        return ""
    if el.get("base64") == "true":
        return base64.b64decode(el.text).decode("utf-8", errors="replace")
    return el.text


def parse_burp_sitemap(path: Path) -> list[DiscoveredURL]:
    tree = ET.parse(path)
    root = tree.getroot()
    results: list[DiscoveredURL] = []

    for item in root.findall(".//item"):
        url = _decode(item.find("url"))
        method = _decode(item.find("method")) or "GET"
        raw_request = _decode(item.find("request"))
        headers: dict[str, str] = {}
        body = None

        if raw_request:
            head, _, tail = raw_request.partition("\r\n\r\n")
            if not tail and "\n\n" in raw_request:
                head, _, tail = raw_request.partition("\n\n")
            lines = head.splitlines()
            for line in lines[1:]:
                if ":" in line:
                    k, _, v = line.partition(":")
                    headers[k.strip()] = v.strip()
            body = tail or None

        results.append(
            DiscoveredURL(
                url=url,
                method=method.upper(),
                source="sitemap",
                body=body,
                content_type=headers.get("Content-Type"),
                headers=headers,
            )
        )
    return results
