"""Correlated OOB confirmation via HTTP Workbench (https://httpworkbench.com),
the hosted/self-hostable platform at github.com/bebiksior/httpworkbench.

Chosen over our own Cloudflare Worker (confirm/oob.py / workers/) because it
needs no domain of our own and, critically, it runs its own authoritative
DNS server per instance — so it detects DNS-only blind SSRF (a target that
resolves the hostname but never completes the HTTP fetch), which a bare
Cloudflare Worker fundamentally cannot see. See workers/oob_responder.js's
own "KNOWN LIMITATION" note for why.

Correlation unit here is the INSTANCE, not a request path or templated
subdomain: one instance = one freshly created hostname, serving one raw
HTTP response we control, with its own log stream covering HTTP, DNS, and
SMTP interactions against that hostname specifically. So the natural design
is one instance per candidate — inject that instance's hostname as the
payload, poll that instance's own logs afterward. No shared-callback
bisection needed, by construction.

Verified against the real API 2026-12-14 (see repo history / conversation
for the exact request/response pairs):
  - POST /api/instances {"raw": "<raw HTTP response>"} -> {"id": "...", ...}
    (no hostname field in the response — the hostname is always
    f"{id}.instances.httpworkbench.com" for the hosted deployment)
  - GET /api/instances/{id}/logs?limit=&cursor=&type=&sinceTimestamp=
    -> {"logs": [{"id","instanceId","type":"http"|"dns"|"smtp","timestamp",
                  "address","raw"}], "nextCursor": ...}
"""
from __future__ import annotations

import time

import httpx

from ssrf_recon.config import Config
from ssrf_recon.output import ConfirmedFinding

INSTANCES_HOST_SUFFIX = "instances.httpworkbench.com"

MAX_RETRIES = 5


def _client(cfg: Config) -> httpx.Client:
    cfg.require_httpworkbench()
    return httpx.Client(
        base_url=cfg.httpworkbench_base_url,
        headers={"Authorization": f"Bearer {cfg.httpworkbench_api_key}"},
        timeout=15,
    )


def _request_with_backoff(client: httpx.Client, method: str, url: str, **kwargs) -> httpx.Response:
    """Found 2026-12-14: a live chunked run against a real target hit
    429 Too Many Requests on httpworkbench's own API (create_instance +
    poll_logs run once per chunk with no pacing of their own -- only the
    target fire goes through confirm_cmd's RateLimiter). A chunked run is
    thousands of API calls to httpworkbench; no client talks to any real
    API at that volume without handling its rate limiting. Exponential
    backoff, capped retries, honors Retry-After when the server sends one."""
    delay = 1.0
    for attempt in range(MAX_RETRIES):
        resp = client.request(method, url, **kwargs)
        if resp.status_code != 429:
            resp.raise_for_status()
            return resp
        if attempt == MAX_RETRIES - 1:
            resp.raise_for_status()
        retry_after = resp.headers.get("retry-after")
        time.sleep(float(retry_after) if retry_after else delay)
        delay *= 2
    raise RuntimeError("unreachable")  # loop always returns or raises


def hostname_for(instance_id: str) -> str:
    return f"{instance_id}.{INSTANCES_HOST_SUFFIX}"


def build_raw_response(
    status_line: str = "HTTP/1.1 200 OK",
    content_type: str = "text/plain",
    body: str = "",
) -> str:
    """Build the raw HTTP response text the instance will serve. Used to
    replicate SSRF-Sheriff's content-type-matching trick: pass a body-
    appropriate content_type (application/json, image/png, etc.) so a
    render/preview sink that expects a specific MIME type back still gets
    one, instead of a plain-text OOB hit it might reject or blank out on.
    """
    return f"{status_line}\r\nContent-Type: {content_type}\r\n\r\n{body}"


def create_instance(cfg: Config, raw_response: str) -> dict:
    with _client(cfg) as client:
        resp = _request_with_backoff(client, "POST", "/api/instances", json={"raw": raw_response})
        return resp.json()


def poll_logs(
    cfg: Config,
    instance_id: str,
    since_timestamp: int | None = None,
    log_type: str | None = None,
    limit: int = 50,
) -> list[dict]:
    params: dict[str, str | int] = {"limit": limit}
    if since_timestamp is not None:
        params["sinceTimestamp"] = since_timestamp
    if log_type:
        params["type"] = log_type
    with _client(cfg) as client:
        resp = _request_with_backoff(client, "GET", f"/api/instances/{instance_id}/logs", params=params)
        return resp.json().get("logs", [])


def logs_to_findings(logs: list[dict], candidate: dict) -> list[ConfirmedFinding]:
    """Any logged interaction at all (http, dns, or smtp) against this
    candidate's dedicated instance is a confirmed hit — there's nothing
    else that could have triggered a DNS lookup or HTTP request against a
    hostname that was only ever injected as this one candidate's payload.
    """
    findings = []
    for log in logs:
        findings.append(ConfirmedFinding(
            candidate_id=candidate["id"],
            url=candidate["url"],
            method=candidate["method"],
            position=candidate["position"],
            param_name=candidate["param_name"],
            confirmation_type=f"oob_{log.get('type', 'http')}",
            evidence=f"{log.get('type')} hit at {log.get('timestamp')} from {log.get('address')}",
        ))
    return findings


def path_to_label(raw_request: str) -> str | None:
    """Pull the path out of a logged HTTP request's raw request-line, e.g.
    'GET /v/http_scheme HTTP/1.1\\r\\n...' -> '/v/http_scheme'. Returns
    None if the raw text isn't a GET/POST/etc request line (e.g. a dns
    log's QNAME dump) or the path is just '/' (no label — the
    bare_hostname form, or a chunk request whose request line we don't
    expect to carry a /p/<id> marker)."""
    first_line = raw_request.split("\r\n", 1)[0].split("\n", 1)[0]
    parts = first_line.split()
    if len(parts) < 2:
        return None
    path = parts[1]
    if path in ("/", ""):
        return None
    return path


def value_form_logs_to_findings(logs: list[dict], candidate: dict, forms: list[tuple[str, str]]) -> list[ConfirmedFinding]:
    """Attribute each hit on a shared value-form-battery instance back to
    the specific form (bare hostname, http scheme, trailing dot, ...)
    that caused it, via the path each form's value carries (see
    confirm/payloads.py:oob_value_forms). A dns-type hit with no
    matching path can't be narrowed past "some form resolved the
    hostname" — reported as such rather than guessed."""
    label_by_path = {f"/v/{label}": label for label, _ in forms if "/v/" in _}
    findings = []
    for log in logs:
        if log.get("type") == "http":
            path = path_to_label(log.get("raw", ""))
            label = label_by_path.get(path, "bare_hostname_or_unmatched")
        else:
            label = "dns_resolution_only"
        findings.append(ConfirmedFinding(
            candidate_id=candidate["id"],
            url=candidate["url"],
            method=candidate["method"],
            position=candidate["position"],
            param_name=candidate["param_name"],
            confirmation_type=f"oob_{log.get('type', 'http')}_form_{label}",
            evidence=f"value-form '{label}' hit at {log.get('timestamp')} from {log.get('address')}",
        ))
    return findings


def chunk_logs_to_findings(logs: list[dict], chunk_candidates: list[dict]) -> list[ConfirmedFinding]:
    """Attribute each http-type hit on a shared chunked instance back to
    the one candidate whose /p/<candidate_id> path it carries. A dns-type
    hit (or an http hit whose path doesn't match any candidate in the
    chunk) can't be narrowed to one candidate — reported against the
    whole chunk so nothing is silently dropped, with an explicit
    'ambiguous' marker rather than a guess."""
    by_id = {c["id"]: c for c in chunk_candidates}
    findings = []
    for log in logs:
        path = path_to_label(log.get("raw", "")) if log.get("type") == "http" else None
        matched_id = None
        if path:
            for cid in by_id:
                if path == f"/p/{cid}":
                    matched_id = cid
                    break

        if matched_id:
            c = by_id[matched_id]
            findings.append(ConfirmedFinding(
                candidate_id=c["id"], url=c["url"], method=c["method"],
                position=c["position"], param_name=c["param_name"],
                confirmation_type=f"oob_{log.get('type')}_chunked",
                evidence=f"{log.get('type')} hit at {log.get('timestamp')} from {log.get('address')}, path {path}",
            ))
        else:
            for c in chunk_candidates:
                findings.append(ConfirmedFinding(
                    candidate_id=c["id"], url=c["url"], method=c["method"],
                    position=c["position"], param_name=c["param_name"],
                    confirmation_type=f"oob_{log.get('type', 'http')}_chunk_ambiguous",
                    evidence=(
                        f"{log.get('type')} hit at {log.get('timestamp')} from {log.get('address')} "
                        f"on a shared chunk instance with no matching /p/<id> path — could be any of "
                        f"{len(chunk_candidates)} candidates in this chunk, re-test individually to confirm"
                    ),
                ))
    return findings
