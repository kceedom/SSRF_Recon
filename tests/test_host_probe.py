"""Tests for recon/host_probe.py -- the generalized, target-agnostic
version of assetnote/surf's technique (added 2026-12-14). All DNS/socket/
HTTP calls are injected fakes; no real network access."""
import httpx

from ssrf_recon.recon.host_probe import (
    classify_host,
    probe_hosts,
    results_to_payload_entries,
)


def test_no_dns_classification():
    r = classify_host("nowhere.example", resolver=lambda h: [])
    assert r.classification == "no_dns"
    assert r.resolved_ips == []


def test_private_ip_classification_short_circuits_before_tcp():
    connector_called = []

    def connector(ip, port, timeout):
        connector_called.append(ip)
        return True

    r = classify_host(
        "internal.example",
        resolver=lambda h: ["10.0.0.5"],
        connector=connector,
    )
    assert r.classification == "private"
    assert connector_called == []  # never needed to TCP-probe a known-private IP


def test_public_unreachable_when_tcp_refused():
    r = classify_host(
        "gated.example",
        resolver=lambda h: ["1.2.3.4"],
        connector=lambda ip, port, timeout: False,
        http_probe=lambda host, timeout: (_ for _ in ()).throw(AssertionError("should not reach HTTP")),
    )
    assert r.classification == "public_unreachable"
    assert "1.2.3.4" in r.resolved_ips


def test_public_reachable_no_cdn():
    resp = httpx.Response(200, headers={"server": "nginx"})
    r = classify_host(
        "normal.example",
        resolver=lambda h: ["1.2.3.4"],
        connector=lambda ip, port, timeout: True,
        http_probe=lambda host, timeout: resp,
    )
    assert r.classification == "public_reachable"
    assert r.cdn_suspected is False


def test_public_reachable_cdn_detected_via_cf_ray():
    resp = httpx.Response(200, headers={"cf-ray": "abc123-SJC"})
    r = classify_host(
        "fronted.example",
        resolver=lambda h: ["1.2.3.4"],
        connector=lambda ip, port, timeout: True,
        http_probe=lambda host, timeout: resp,
    )
    assert r.classification == "public_reachable"
    assert r.cdn_suspected is True
    assert r.cdn_signal == "cloudflare"


def test_tcp_ok_but_no_http_response_still_distinguished_from_refusal():
    r = classify_host(
        "nonhttp.example",
        resolver=lambda h: ["1.2.3.4"],
        connector=lambda ip, port, timeout: True,
        http_probe=lambda host, timeout: None,
    )
    assert r.classification == "public_unreachable"
    assert "TCP connect succeeded" in r.detail


def test_probe_hosts_runs_all_hosts_concurrently():
    results = probe_hosts(
        ["a.example", "b.example", "c.example"],
        resolver=lambda h: [],
    )
    assert {r.host for r in results} == {"a.example", "b.example", "c.example"}
    assert all(r.classification == "no_dns" for r in results)


def test_results_to_payload_entries_only_public_unreachable():
    from ssrf_recon.output import HostProbeResult
    results = [
        HostProbeResult(host="a.example", resolved_ips=["1.2.3.4"], classification="public_unreachable"),
        HostProbeResult(host="b.example", resolved_ips=["10.0.0.1"], classification="private"),
        HostProbeResult(host="c.example", resolved_ips=["1.2.3.4"], classification="public_reachable"),
    ]
    entries = results_to_payload_entries(results)
    hosts_emitted = {value for _, value, _ in entries}
    assert any("a.example" in v for v in hosts_emitted)
    assert not any("b.example" in v for v in hosts_emitted)
    assert not any("c.example" in v for v in hosts_emitted)
    assert len(entries) == 2  # https + http for the one public_unreachable host
