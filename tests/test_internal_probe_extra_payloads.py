"""Regression test for the 2026-12-14 addition: run_internal_probe can
merge in extra_payloads (from recon/host_probe.py's probe-hosts command)
alongside the static INTERNAL_TARGET_PAYLOADS list."""
import httpx

from ssrf_recon.confirm.internal_probe import CONTROL_URL, run_internal_probe
from ssrf_recon.output import Candidate


def _candidate():
    return Candidate(
        id="a", url="https://t.example/x", method="GET", position="get",
        param_name="url", original_value=None, match_reasons=["wordlist_bruteforce"],
    )


def test_extra_payload_fires_and_can_differ_from_control():
    seen_urls = []

    def handler(request):
        seen_urls.append(str(request.url))
        if "surf-candidate.example" in str(request.url):
            return httpx.Response(200)
        return httpx.Response(404)  # control and static payloads: no differential

    client = httpx.Client(transport=httpx.MockTransport(handler))
    extra = [("surf_external_https_surf-candidate.example",
              "https://surf-candidate.example/", {})]

    findings = run_internal_probe(client, _candidate(), extra_payloads=extra)

    assert any("surf-candidate.example" in f.evidence for f in findings)
    assert any(CONTROL_URL in u or "surf-candidate.example" in u for u in seen_urls)


def test_no_extra_payloads_is_backward_compatible():
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    findings = run_internal_probe(client, _candidate())  # no extra_payloads arg at all
    assert findings == []  # everything 404s same as control -- no differential
