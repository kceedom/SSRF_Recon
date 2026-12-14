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


def value_form_urls(cfg: Config) -> list[tuple[str, str, str]]:
    """(label, correlation_id, url) triples -- one fresh correlation_id
    per form, added 2026-12-14 as the Worker/Collaborator-style backend's
    equivalent of confirm/payloads.py:oob_value_forms (built for
    httpworkbench's per-instance model). Deliberately excludes a
    bare_hostname form: this backend only ever sees a completed HTTP(S)
    request (see module docstring's KNOWN LIMITATION), so a value that's
    never put through an HTTP client at all -- just resolved as a raw
    hostname -- produces nothing here no matter what. That form needs
    httpworkbench or Collaborator/interactsh's own DNS server instead."""
    forms = []
    for label in ("http_scheme", "https_scheme", "explicit_port", "trailing_dot", "userinfo_prefix"):
        cid = new_correlation_id()
        base = build_oob_url(cfg, cid)  # https://{host}/c/{cid}
        if label == "http_scheme":
            url = base.replace("https://", "http://", 1)
        elif label == "https_scheme":
            url = base
        elif label == "explicit_port":
            url = base.replace(f"https://{cfg.oob_host}/", f"https://{cfg.oob_host}:443/", 1)
        elif label == "trailing_dot":
            url = base.replace(f"https://{cfg.oob_host}/", f"https://{cfg.oob_host}./", 1)
        elif label == "userinfo_prefix":
            url = base.replace("https://", "https://x@", 1)
        forms.append((label, cid, url))
    return forms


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
    """Entries may be a plain candidate dict (legacy — one correlation_id
    per candidate), or {"candidate": {...}, "label": "..."} when the id
    was issued as part of the value-form battery (value_form_urls) — the
    label becomes part of confirmation_type so a hit is attributed to the
    specific form that fired, not just "this candidate, somehow"."""
    findings: list[ConfirmedFinding] = []
    for hit in hits:
        entry = candidate_by_correlation_id.get(hit.get("correlation_id", ""))
        if not entry:
            continue  # hit for a correlation_id we didn't issue — ignore
        candidate = entry.get("candidate", entry)
        label = entry.get("label") if "candidate" in entry else None
        conf_type = f"oob_http_form_{label}" if label else "oob_http"
        evidence = f"hit at {hit.get('timestamp')} from {hit.get('client_ip')}"
        if label:
            evidence += f", form={label}"
        findings.append(ConfirmedFinding(
            candidate_id=candidate["id"],
            url=candidate["url"],
            method=candidate["method"],
            position=candidate["position"],
            param_name=candidate["param_name"],
            confirmation_type=conf_type,
            evidence=evidence,
        ))
    return findings
