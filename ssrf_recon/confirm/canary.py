"""Non-blind confirmation — proves a hit with zero OOB infrastructure, for
sinks that can actually reach the injected target. Three independent checks
because one shape of check misses two real sink types:

  - text     : classic echo/proxy sinks — a known string from the fetched
               page shows up in the response (See-SURF's mechanism)
  - redirect : sinks that only ever follow a server-issued 3xx, never take
               a raw literal URL — checked via actual redirect hops only
  - image    : screenshot/preview/render sinks report success/failure
               rather than echoing bytes at all — a 200 with an image/*
               content-type on the sink's own response IS the signal, but
               ONLY relative to a baseline/control response for the same
               endpoint — see CORRECTION below.

CORRECTION (2026-12-14, live-target run against a real in-scope target):
both redirect and image checks false-positived on their very first live
fire, against a plain analytics tracking-pixel beacon (`__Analytics-Start`)
that takes a `url` parameter shaped exactly like an SSRF candidate.

  - redirect: the old check included the FINAL response (not just
    response.history) in its canary_host search. For a get/path-position
    injection, the final request URL trivially contains the canary string
    we just put there — guaranteed false positive on every such candidate,
    independent of whether any redirect occurred. Fixed: only ever inspect
    response.history (actual 3xx hops); if there were none, there was no
    redirect, full stop.
  - image: the endpoint unconditionally returns image/gif (a static 1x1
    tracking pixel) regardless of what's in `url`. A one-shot
    status==200 + content-type check can't distinguish "this sink rendered
    our canary target" from "this sink always returns an image, by
    design, no matter the input." Fixed: requires a baseline/control
    response (same request, a value that cannot resolve as anything
    canary-related) — only a real signal if the baseline did NOT also
    satisfy the image/200 check, or if the body differs in a way a fixed
    beacon wouldn't produce.
"""
from __future__ import annotations

import httpx

from ssrf_recon.config import Config

CONTROL_VALUE = "ssrf-recon-control-9f3a1b2c-not-a-url"


def check_text_canary(response_text: str, canary_string: str) -> bool:
    return canary_string in response_text


def check_redirect_canary(response: httpx.Response, canary_host: str) -> bool:
    """Only real 3xx hops count. response.history is empty when no
    redirect occurred — in that case response.url is just the request we
    sent, which trivially contains the canary for any get/path-position
    injection, so it must never be checked on its own."""
    for hop in response.history:
        if canary_host in str(hop.url):
            return True
    if response.history and canary_host in str(response.url):
        return True
    return False


def _is_image_response(response: httpx.Response) -> bool:
    content_type = response.headers.get("content-type", "")
    return (
        response.status_code == 200
        and content_type.startswith("image/")
        and len(response.content) > 0
    )


def check_image_canary(
    response: httpx.Response, baseline_response: httpx.Response | None = None
) -> bool:
    if not _is_image_response(response):
        return False
    if baseline_response is None:
        # No control available — same weak one-shot check as before,
        # kept only for callers that can't afford a second request.
        return True
    if not _is_image_response(baseline_response):
        # Baseline didn't render an image at all; the canary request did.
        return True
    # Both rendered an image — only a real signal if the bytes actually
    # differ (a fixed beacon returns byte-identical output regardless of
    # input).
    return response.content != baseline_response.content


def run_canary_checks(
    response: httpx.Response,
    cfg: Config,
    baseline_response: httpx.Response | None = None,
) -> list[str]:
    hits: list[str] = []
    if check_text_canary(response.text, cfg.canary_string):
        hits.append("canary_text")
    if check_redirect_canary(response, httpx.URL(cfg.canary_url).host):
        hits.append("canary_redirect")
    if check_image_canary(response, baseline_response):
        hits.append("canary_image")
    return hits
