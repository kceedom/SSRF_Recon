"""Tests for confirm/content_type_guess.py -- the text-shaped half of
ssrf-sheriff's content-type-matching trick (image/binary types are a
confirmed dead end on httpworkbench's transport, see module docstring)."""
import json

from ssrf_recon.confirm.content_type_guess import (
    DEFAULT_CONTENT_TYPE,
    build_response_body,
    guess_content_type,
)


def test_json_keyword_in_param_name():
    assert guess_content_type("callback", "https://t.example/x") == "application/json"


def test_json_keyword_in_url():
    assert guess_content_type("value", "https://t.example/api/webhook") == "application/json"


def test_xml_keyword():
    assert guess_content_type("feed", "https://t.example/x") == "application/xml"


def test_csv_keyword():
    assert guess_content_type("export", "https://t.example/x") == "text/csv"


def test_html_keyword():
    assert guess_content_type("preview", "https://t.example/x") == "text/html"


def test_no_keyword_falls_back_to_default():
    assert guess_content_type("url", "https://t.example/x") == DEFAULT_CONTENT_TYPE


def test_match_is_case_insensitive():
    assert guess_content_type("CALLBACK", "https://t.example/X") == "application/json"


def test_build_json_body_embeds_token_and_parses():
    body = build_response_body("application/json", "ssrf-recon:abc")
    assert json.loads(body)["token"] == "ssrf-recon:abc"


def test_build_xml_body_embeds_token():
    body = build_response_body("application/xml", "ssrf-recon:abc")
    assert "<token>ssrf-recon:abc</token>" in body


def test_build_csv_body_embeds_token():
    body = build_response_body("text/csv", "ssrf-recon:abc")
    assert "ssrf-recon:abc" in body.splitlines()


def test_build_html_body_embeds_token():
    body = build_response_body("text/html", "ssrf-recon:abc")
    assert "ssrf-recon:abc" in body
    assert body.startswith("<html>")


def test_build_plain_body_is_just_the_token():
    assert build_response_body("text/plain", "ssrf-recon:abc") == "ssrf-recon:abc"
