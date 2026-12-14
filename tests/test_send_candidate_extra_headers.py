"""Regression test for the 2026-12-14 header-pairing addition to
internal_probe: send_candidate's new extra_headers kwarg must land on the
actual outgoing request, merged with (not replacing) whatever headers the
candidate itself already carries."""
import httpx

from ssrf_recon.output import Candidate
from ssrf_recon.transport.http_client import send_candidate


def test_extra_headers_merge_into_request():
    captured = {}

    def handler(request):
        captured["headers"] = dict(request.headers)
        return httpx.Response(200)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    candidate = Candidate(
        id="a", url="https://t.example/x", method="GET", position="header",
        param_name="X-Forwarded-For", original_value=None,
        match_reasons=["wordlist_bruteforce"], headers={"X-Forwarded-For": "{{PAYLOAD}}"},
    )

    send_candidate(client, candidate, "http://169.254.169.254/computeMetadata/v1/",
                    extra_headers={"Metadata-Flavor": "Google"})

    assert captured["headers"]["x-forwarded-for"] == "http://169.254.169.254/computeMetadata/v1/"
    assert captured["headers"]["metadata-flavor"] == "Google"


def test_no_extra_headers_is_a_no_op():
    captured = {}

    def handler(request):
        captured["headers"] = dict(request.headers)
        return httpx.Response(200)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    candidate = Candidate(
        id="a", url="https://t.example/x", method="GET", position="get",
        param_name="url", original_value=None, match_reasons=["wordlist_bruteforce"],
    )

    send_candidate(client, candidate, "http://127.0.0.1/")

    assert "metadata-flavor" not in captured["headers"]
    assert "metadata" not in captured["headers"]
