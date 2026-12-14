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

import httpx

from ssrf_recon.config import Config
from ssrf_recon.output import ConfirmedFinding

INSTANCES_HOST_SUFFIX = "instances.httpworkbench.com"


def _client(cfg: Config) -> httpx.Client:
    cfg.require_httpworkbench()
    return httpx.Client(
        base_url=cfg.httpworkbench_base_url,
        headers={"Authorization": f"Bearer {cfg.httpworkbench_api_key}"},
        timeout=15,
    )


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
        resp = client.post("/api/instances", json={"raw": raw_response})
        resp.raise_for_status()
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
        resp = client.get(f"/api/instances/{instance_id}/logs", params=params)
        resp.raise_for_status()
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
