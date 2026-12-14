"""Regression test for the 2026-12-14 bug: a live chunked run against a
real target hit 429 Too Many Requests on httpworkbench's own API (no
backoff existed at all -- the first 429 crashed the whole run). Verifies
_request_with_backoff retries past a 429 and returns the eventual 200,
with no real network and no real sleep."""
import httpx
import pytest

from ssrf_recon.confirm.httpworkbench import MAX_RETRIES, _request_with_backoff


def _transport(responses):
    calls = {"n": 0}

    def handler(request):
        resp = responses[min(calls["n"], len(responses) - 1)]
        calls["n"] += 1
        return resp

    return httpx.MockTransport(handler), calls


def test_backoff_retries_past_one_429_then_succeeds(monkeypatch):
    monkeypatch.setattr("ssrf_recon.confirm.httpworkbench.time.sleep", lambda s: None)
    responses = [
        httpx.Response(429, headers={}),
        httpx.Response(200, json={"id": "abc"}),
    ]
    transport, calls = _transport(responses)
    client = httpx.Client(transport=transport, base_url="https://httpworkbench.com")
    resp = _request_with_backoff(client, "POST", "/api/instances", json={"raw": "x"})
    assert resp.status_code == 200
    assert calls["n"] == 2


def test_backoff_honors_retry_after_header(monkeypatch):
    slept = []
    monkeypatch.setattr("ssrf_recon.confirm.httpworkbench.time.sleep", lambda s: slept.append(s))
    responses = [
        httpx.Response(429, headers={"retry-after": "3"}),
        httpx.Response(200, json={"logs": []}),
    ]
    transport, calls = _transport(responses)
    client = httpx.Client(transport=transport, base_url="https://httpworkbench.com")
    resp = _request_with_backoff(client, "GET", "/api/instances/x/logs")
    assert resp.status_code == 200
    assert slept == [3.0]


def test_backoff_raises_after_max_retries_exhausted(monkeypatch):
    monkeypatch.setattr("ssrf_recon.confirm.httpworkbench.time.sleep", lambda s: None)
    responses = [httpx.Response(429, headers={})] * (MAX_RETRIES + 2)
    transport, calls = _transport(responses)
    client = httpx.Client(transport=transport, base_url="https://httpworkbench.com")
    with pytest.raises(httpx.HTTPStatusError):
        _request_with_backoff(client, "GET", "/api/instances/x/logs")
    assert calls["n"] == MAX_RETRIES
