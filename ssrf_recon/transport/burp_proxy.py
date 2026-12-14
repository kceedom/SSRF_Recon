"""Optional: tunnel every request through Burp (or any) HTTP(S) proxy, for
visibility into proxy history while this tool runs — same instinct as
extended-ssrf-search's Burp-tunnel option. HTTP/2 is disabled here because
Burp's upstream proxying of h2 is unreliable; plain h1 through the proxy is
the safe default.
"""
from __future__ import annotations

import httpx

from ssrf_recon.config import Config


def build_proxied_client(cfg: Config) -> httpx.Client:
    if not cfg.proxy:
        raise RuntimeError("SSRF_RECON_PROXY not set in .env — nothing to tunnel through")
    return httpx.Client(http2=False, proxy=cfg.proxy, timeout=15, verify=False)
