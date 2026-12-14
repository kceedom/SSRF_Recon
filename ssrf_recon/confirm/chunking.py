"""GET/POST-form/POST-JSON/multipart/header parameter chunking — batch N
wordlist-bruteforce candidates into ONE request instead of firing N
separate ones, for the request classes that have more than one
independent slot per request.

Source technique: Damian89/extended-ssrf-search's Tests.py +
HttpParameter.py (get_data_for_get_in_chunks / config.chunk_size_get) —
read from raw source 2026-12-14. That implementation shares ONE callback
value across every member of a chunk, so a hit only ever means "something
in this chunk" with no way to narrow further short of a manual re-test.

Improvement here: each candidate keeps a distinguishable path on the
SAME shared httpworkbench instance (.../p/<candidate_id>), so one poll of
that instance's logs disambiguates exactly which candidate(s) fired —
no separate re-fire pass needed, because httpworkbench logs the full raw
request including path, not just "an instance was hit."

Positions with exactly one slot per request — path, host_header — are
NOT chunkable (a request has one path and one Host header) and keep
firing individually; this module only ever groups the other five.
"""
from __future__ import annotations

from ssrf_recon.output import Candidate

CHUNKABLE_POSITIONS = {"get", "post_form", "post_json", "multipart", "header"}
DEFAULT_CHUNK_SIZE = 10


def group_for_chunking(candidates: list[Candidate]) -> dict[tuple[str, str, str], list[Candidate]]:
    """Group bruteforce candidates that can share one request: same URL,
    method, and position. Non-bruteforce (real name/value-shape) matches
    and non-chunkable positions are excluded — callers fire those
    individually, one instance each, with the full oob_value_forms()
    battery."""
    groups: dict[tuple[str, str, str], list[Candidate]] = {}
    for c in candidates:
        if c.position not in CHUNKABLE_POSITIONS:
            continue
        if "wordlist_bruteforce" not in c.match_reasons:
            continue
        groups.setdefault((c.url, c.method, c.position), []).append(c)
    return groups


def chunk_list(items: list, size: int = DEFAULT_CHUNK_SIZE) -> list[list]:
    return [items[i:i + size] for i in range(0, len(items), size)]
