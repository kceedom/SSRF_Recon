import json

from ssrf_recon.matching.name_match import name_matches, walk_json_keys
from ssrf_recon.matching.value_shape import value_shape_matches
from ssrf_recon.matching.positions import build_request
from ssrf_recon.output import Candidate


def test_name_matches_nested_keyword():
    assert "webhook" in name_matches("webhook_url")
    assert name_matches("totally_unrelated") == []


def test_walk_json_keys_nested():
    data = {"options": {"webhook": {"url": "https://example.com"}}}
    paths = dict(walk_json_keys(data))
    assert paths["options.webhook.url"] == "https://example.com"


def test_value_shape_absolute_url():
    assert "absolute_url" in value_shape_matches("https://internal.example/")


def test_value_shape_base64_hidden_url():
    import base64
    hidden = base64.b64encode(b"file:///etc/passwd").decode()
    reasons = value_shape_matches(hidden)
    assert any("decoded" in r for r in reasons)


def test_build_request_get_mutates_existing_param():
    c = Candidate(
        id="x", url="https://target/fetch?url=https://old", method="GET",
        position="get", param_name="url", original_value="https://old",
        match_reasons=["name:url"],
    )
    req = build_request(c, "https://OOB")
    assert "url=https%3A%2F%2FOOB" in req["url"] or "url=https://OOB" in req["url"]


def test_build_request_post_json_wordlist_placeholder():
    c = Candidate(
        id="x", url="https://target/api", method="POST", position="post_json",
        param_name="callback_url", original_value=None, match_reasons=["wordlist_bruteforce"],
        body_template=json.dumps({"callback_url": "{{PAYLOAD}}"}),
    )
    req = build_request(c, "https://OOB")
    assert json.loads(req["content"]) == {"callback_url": "https://OOB"}
