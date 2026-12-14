"""Correlated blind-OOB confirmation, built around our own Cloudflare
Worker rather than Burp Collaborator's polling protocol.

Why not Collaborator: `collaborator_generate`/`collaborator_poll` only exist
inside a running Burp instance, reached from Claude Code via its MCP bridge.
A standalone script run independently of Claude Code (which is the whole
point of this tool) has no access to that bridge — it needs an OOB mechanism
reachable over plain HTTPS on its own. See workers/oob_responder.js.

Correlation is path-based (/c/<uuid>), not templated-subdomain like Lorsrf —
workers.dev doesn't support wildcard subdomains without a custom DNS zone,
so every candidate gets its own path instead. One correlation_id per
candidate, generated locally and kept in a map; the server just logs hits
against whatever id it's given and never needs to know what they mean.

KNOWN LIMITATION: this only sees HTTP(S) interactions. A target that
resolves the hostname via DNS but never sends an HTTP request (DNS-only
blind SSRF — which Collaborator/interactsh detect via their own
authoritative DNS server) is invisible to a bare Cloudflare Worker. That
would need a real DNS server component, which is out of scope for v1 — this
module does NOT claim to detect it, "oob_dns" is not a type this produces.
"""
from __future__ import annotations

import uuid

import httpx

from ssrf_recon.config import Config
from ssrf_recon.output import ConfirmedFinding


def new_correlation_id() -> str:
    return uuid.uuid4().hex


def build_oob_url(cfg: Config, correlation_id: str, content_type_hint: str | None = None) -> str:
    suffix = f".{content_type_hint}" if content_type_hint else ""
    return f"https://{cfg.oob_host}/c/{correlation_id}{suffix}"


def poll_hits(cfg: Config, since: str | None = None) -> list[dict]:
    cfg.require_oob()
    params = {"secret": cfg.oob_shared_secret}
    if since:
        params["since"] = since
    resp = httpx.get(f"https://{cfg.oob_host}/api/hits", params=params, timeout=10)
    resp.raise_for_status()
    return resp.json().get("hits", [])


def match_hits_to_candidates(
    hits: list[dict], candidate_by_correlation_id: dict[str, dict]
) -> list[ConfirmedFinding]:
    findings: list[ConfirmedFinding] = []
    for hit in hits:
        candidate = candidate_by_correlation_id.get(hit.get("correlation_id", ""))
        if not candidate:
            continue  # hit for a correlation_id we didn't issue — ignore
        findings.append(ConfirmedFinding(
            candidate_id=candidate["id"],
            url=candidate["url"],
            method=candidate["method"],
            position=candidate["position"],
            param_name=candidate["param_name"],
            confirmation_type="oob_http",
            evidence=f"hit at {hit.get('timestamp')} from {hit.get('client_ip')}",
        ))
    return findings
