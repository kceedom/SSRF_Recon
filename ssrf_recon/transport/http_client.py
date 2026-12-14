"""HTTP transport — httpx-based for native HTTP/2 (many CDN-fronted modern
APIs prefer or require it; plain `requests` is HTTP/1.1 only), with a fixed
rate limiter so a big candidate batch doesn't hammer one host back-to-back
(same instinct as extended-ssrf-search's request shuffling).
"""
from __future__ import annotations

import time

import httpx

from ssrf_recon.config import Config
from ssrf_recon.matching.positions import build_chunked_request, build_request
from ssrf_recon.output import Candidate


def build_client(cfg: Config, extra_headers: dict[str, str] | None = None) -> httpx.Client:
    headers = {"User-Agent": "ssrf-recon/0.1 (+https://github.com/kceedom/SSRF_Recon)"}
    if extra_headers:
        headers.update(extra_headers)
    return httpx.Client(
        http2=True,
        headers=headers,
        proxy=cfg.proxy,
        timeout=15,
        verify=False,  # internal/self-signed targets are common in authorized testing
    )


class RateLimiter:
    def __init__(self, delay_ms: int):
        self.delay_s = delay_ms / 1000
        self._last = 0.0

    def wait(self) -> None:
        remaining = self.delay_s - (time.monotonic() - self._last)
        if remaining > 0:
            time.sleep(remaining)
        self._last = time.monotonic()


def send_candidate(
    client: httpx.Client, candidate: Candidate, payload: str,
    extra_headers: dict[str, str] | None = None,
) -> httpx.Response:
    kwargs = build_request(candidate, payload)
    if extra_headers:
        kwargs["headers"] = {**kwargs["headers"], **extra_headers}
    return client.request(follow_redirects=True, **kwargs)


def send_chunk(client: httpx.Client, candidates: list[Candidate], payloads: dict[str, str]) -> httpx.Response:
    kwargs = build_chunked_request(candidates, payloads)
    return client.request(follow_redirects=True, **kwargs)
