"""Non-blind confirmation — proves a hit with zero OOB infrastructure, for
sinks that can actually reach the injected target. Three independent checks
because one shape of check misses two real sink types:

  - text     : classic echo/proxy sinks — a known string from the fetched
               page shows up in the response (See-SURF's mechanism)
  - redirect : sinks that only ever follow a server-issued 3xx, never take
               a raw literal URL — checked via the response's redirect
               history, not just its final body
  - image    : screenshot/preview/render sinks report success/failure
               rather than echoing bytes at all — a 200 with an image/*
               content-type on the sink's own response IS the signal
"""
from __future__ import annotations

import httpx

from ssrf_recon.config import Config


def check_text_canary(response_text: str, canary_string: str) -> bool:
    return canary_string in response_text


def check_redirect_canary(response: httpx.Response, canary_host: str) -> bool:
    for hop in [response, *response.history]:
        if canary_host in str(hop.url):
            return True
    return False


def check_image_canary(response: httpx.Response) -> bool:
    content_type = response.headers.get("content-type", "")
    return (
        response.status_code == 200
        and content_type.startswith("image/")
        and len(response.content) > 0
    )


def run_canary_checks(response: httpx.Response, cfg: Config) -> list[str]:
    hits: list[str] = []
    if check_text_canary(response.text, cfg.canary_string):
        hits.append("canary_text")
    if check_redirect_canary(response, httpx.URL(cfg.canary_url).host):
        hits.append("canary_redirect")
    if check_image_canary(response):
        hits.append("canary_image")
    return hits
