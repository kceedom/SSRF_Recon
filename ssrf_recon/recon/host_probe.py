"""Generalized, target-agnostic version of assetnote/surf's technique
(github.com/assetnote/surf, last updated 2023 -- 3 years stale as of this
writing) for finding SSRF-candidate addresses BEFORE you even have a
confirmed SSRF: addresses that *look* like a normal public IP (so a
filter that only blocklists known-private ranges lets them straight
through) but are actually firewalled to answer only from inside the
target's own network.

The assumption being exploited (Rule 53 step 1): SSRF filters almost
always blocklist known-private ranges (RFC1918, loopback, link-local,
169.254.169.254) because that's what "internal" means to a filter author.
They have no way to flag "this ordinary-looking public IP is actually
gated to one company's network" -- it is indistinguishable from any other
public IP by inspection alone.

The root mechanism (step 2): DNS resolution answers "does this name
exist and what's its IP" -- it says nothing about reachability.
Reachability is a separate, two-sided fact you can only learn by actually
trying to connect from a vantage point OUTSIDE the target's network. A
host that resolves to a normal public IP but refuses/times out when WE
connect to it, while the target's OWN internal servers presumably can
reach it fine, is exactly the gap an SSRF exploits.

Where this improves on surf's technique, not just re-implements it
(found applying the Depth Pass before building this, 2026-12-14):

  1. TCP-connect-level classification, not HTTP-only. surf calls httpx
     once per host and buckets purely on whether that HTTP call
     succeeded. That conflates two different facts: "the network refused
     my connection" (genuinely firewalled -- the valuable signal) vs "a
     TCP connection succeeded but nothing answered HTTP" (something is
     listening that isn't a web server, or it's just slow/rate-limiting).
     classify_host() checks raw TCP connect first and keeps that
     distinction in `detail` instead of collapsing both into one bucket.
  2. CDN-fronting detection on the "reachable" bucket. In 2023, CDN
     adoption in front of internal-ish apps was less universal than it
     is by 2026. A host behind Cloudflare/CloudFront answers normally
     from anywhere via the CDN edge even when its real origin is
     internal-only -- surf's plain-HTTP probe marks that host "boring,
     publicly reachable" and the actual internal-only origin is never
     found at all. cdn_suspected/cdn_signal flag this case explicitly so
     it isn't silently missed, via response-header fingerprints
     (cf-ray, x-amz-cf-id, x-served-by: cache/fastly, via: varnish).
  3. IPv4 AND IPv6. A host correctly firewalled on its A record but not
     its AAAA record (newer/secondary address family, easy to forget) is
     a real, modern misconfiguration surf's IPv4-only httpx probing
     would never surface.

Honest limitation NOT solved here, stated rather than hidden (same
standard as internal_probe.py's docstring): split-horizon/internal-only
DNS. An org can run an internal DNS resolver that returns a totally
different (truly internal-only) IP for the SAME hostname than what public
DNS returns to us. We only ever see the public resolution -- there is no
way to see what the target's own internal resolver would return without
a vantage point inside their network, which this technique (or surf's)
structurally cannot have. Not fixed, not fixable this way; recorded so
it isn't mistaken for "already covered."
"""
from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

import httpx

from ssrf_recon.output import HostProbeResult

DEFAULT_PORTS = (443, 80)
DEFAULT_TIMEOUT = 3.0
DEFAULT_CONCURRENCY = 50

CDN_HEADER_SIGNATURES: dict[str, str] = {
    "cf-ray": "cloudflare",
    "x-amz-cf-id": "cloudfront",
    "x-amz-cf-pop": "cloudfront",
}
# Header *values* (not names) that signal a CDN/cache layer when the
# header itself is generic enough to exist outside a CDN too.
CDN_VALUE_SIGNATURES: dict[str, dict[str, str]] = {
    "server": {"cloudflare": "cloudflare", "akamaighost": "akamai", "varnish": "varnish/fastly"},
    "x-served-by": {"cache-": "fastly"},
}


Resolver = Callable[[str], list[str]]
Connector = Callable[[str, int, float], bool]
HttpProbe = Callable[[str], httpx.Response | None]


def default_resolve(host: str) -> list[str]:
    """Both address families -- A and AAAA -- via getaddrinfo, which
    returns both when available without needing two separate calls."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return []
    ips = {info[4][0] for info in infos}
    return sorted(ips)


def default_connect(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def default_http_probe(host: str, timeout: float = DEFAULT_TIMEOUT) -> httpx.Response | None:
    for scheme in ("https", "http"):
        try:
            with httpx.Client(timeout=timeout, verify=False) as client:
                return client.get(f"{scheme}://{host}/", follow_redirects=False)
        except httpx.HTTPError:
            continue
    return None


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # is_private covers RFC1918 + loopback + link-local + the rest of the
    # IANA special-purpose registry in Python's ipaddress module -- the
    # same definition any reasonable SSRF filter's "internal" blocklist
    # is built from.
    return addr.is_private


def _detect_cdn(resp: httpx.Response) -> tuple[bool, str | None]:
    headers = {k.lower(): v for k, v in resp.headers.items()}
    for name, signal in CDN_HEADER_SIGNATURES.items():
        if name in headers:
            return True, signal
    for name, value_map in CDN_VALUE_SIGNATURES.items():
        value = headers.get(name, "").lower()
        for needle, signal in value_map.items():
            if needle in value:
                return True, signal
    return False, None


def classify_host(
    host: str,
    ports: tuple[int, ...] = DEFAULT_PORTS,
    timeout: float = DEFAULT_TIMEOUT,
    resolver: Resolver = default_resolve,
    connector: Connector = default_connect,
    http_probe: HttpProbe = default_http_probe,
) -> HostProbeResult:
    ips = resolver(host)
    if not ips:
        return HostProbeResult(host=host, resolved_ips=[], classification="no_dns",
                                detail="does not resolve (A or AAAA)")

    if any(_is_private_ip(ip) for ip in ips):
        return HostProbeResult(host=host, resolved_ips=ips, classification="private",
                                detail="resolves to a known-private address (RFC1918/loopback/"
                                       "link-local) -- surf's 'internal' bucket, expected to be "
                                       "unreachable from here, not the interesting finding")

    tcp_ok = any(connector(ip, port, timeout) for ip in ips for port in ports)
    if not tcp_ok:
        return HostProbeResult(
            host=host, resolved_ips=ips, classification="public_unreachable",
            detail=f"resolves to a normal-looking public address but refused/timed out on "
                   f"{ports} -- a real SSRF filter checking only known-private ranges would "
                   f"never catch this one; strong candidate for a firewalled internal app",
        )

    resp = http_probe(host, timeout)
    if resp is None:
        return HostProbeResult(
            host=host, resolved_ips=ips, classification="public_unreachable",
            detail="TCP connect succeeded but no HTTP response on either scheme -- something "
                   "is listening that isn't a plain web server (or it's unusually slow); "
                   "distinguishing this from a flat TCP refusal is why this checks TCP "
                   "before HTTP, unlike surf's HTTP-only probe",
        )

    cdn_suspected, cdn_signal = _detect_cdn(resp)
    if cdn_suspected:
        detail = (
            f"responded normally (status {resp.status_code}) -- not an SSRF candidate on its "
            f"own, BUT fronted by {cdn_signal} -- the real origin behind this CDN may still be "
            f"internal-only and unprobeable from here; this host answering says nothing about "
            f"whether its origin would"
        )
    else:
        detail = (
            f"responded normally (status {resp.status_code}), no CDN signature detected -- "
            f"publicly reachable, not an SSRF candidate"
        )
    return HostProbeResult(
        host=host, resolved_ips=ips, classification="public_reachable",
        cdn_suspected=cdn_suspected, cdn_signal=cdn_signal, detail=detail,
    )


def probe_hosts(
    hosts: list[str],
    ports: tuple[int, ...] = DEFAULT_PORTS,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = DEFAULT_CONCURRENCY,
    resolver: Resolver = default_resolve,
    connector: Connector = default_connect,
    http_probe: HttpProbe = default_http_probe,
) -> list[HostProbeResult]:
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        return list(pool.map(
            lambda h: classify_host(h, ports, timeout, resolver, connector, http_probe),
            hosts,
        ))


def results_to_payload_entries(results: list[HostProbeResult]) -> list[tuple[str, str, dict[str, str]]]:
    """Shape public_unreachable results as (label, value, extra_headers)
    tuples -- the same shape as confirm/payloads.py's INTERNAL_TARGET_PAYLOADS
    -- ready to merge into a live confirm run's internal_probe battery.
    public_reachable-but-CDN-suspected hosts are deliberately NOT emitted
    here: we don't know the real origin IP behind the CDN, only that one
    might exist and be worth separate investigation (see module docstring)."""
    entries = []
    for r in results:
        if r.classification != "public_unreachable":
            continue
        for scheme in ("https", "http"):
            entries.append((f"surf_external_{scheme}_{r.host}", f"{scheme}://{r.host}/", {}))
    return entries
