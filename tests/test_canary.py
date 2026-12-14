"""Regression tests for the false-positive bugs found 2026-12-14 running
the tool against a real target's analytics tracking-pixel beacon endpoint:
a fixed GET-position request URL always contains the canary string (no
redirect needed), and a static image/* response always passes a one-shot
image check. Both reproduced here with synthetic responses, no network."""
import httpx

from ssrf_recon.confirm.canary import check_image_canary, check_redirect_canary


def _resp(url, status=200, content_type="text/html", body=b"", history=None):
    return httpx.Response(
        status_code=status,
        headers={"content-type": content_type},
        content=body,
        request=httpx.Request("GET", url),
        history=history or [],
    )


def test_redirect_canary_no_false_positive_on_unredirected_get():
    # The request URL itself carries the canary (it's a get-position
    # injection) but no redirect ever happened — must NOT match.
    resp = _resp("https://target.example/beacon?url=http://canary.example/")
    assert check_redirect_canary(resp, "canary.example") is False


def test_redirect_canary_matches_real_redirect_hop():
    hop = _resp("https://target.example/beacon?url=http://canary.example/", status=302)
    final = _resp("http://canary.example/", history=[hop])
    assert check_redirect_canary(final, "canary.example") is True


def test_image_canary_no_false_positive_on_fixed_beacon():
    # A tracking-pixel endpoint that always returns the same image/gif
    # regardless of the injected value — baseline and canary responses
    # are byte-identical, so this must NOT count as a hit.
    pixel = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
    baseline = _resp("https://target.example/beacon?url=control", content_type="image/gif", body=pixel)
    canary = _resp("https://target.example/beacon?url=http://canary.example/", content_type="image/gif", body=pixel)
    assert check_image_canary(canary, baseline) is False


def test_image_canary_matches_when_body_differs_from_baseline():
    baseline = _resp("https://target.example/beacon?url=control", content_type="image/gif", body=b"fixed-pixel")
    canary = _resp("https://target.example/beacon?url=http://canary.example/", content_type="image/png", body=b"actually-fetched-remote-image-bytes")
    assert check_image_canary(canary, baseline) is True
