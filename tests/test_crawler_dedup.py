"""Regression test for the 2026-12-14 fix: discover_spa's dedup was exact
(method, url) string match only, so the same endpoint reached with a
trailing slash, reordered query params, or a #fragment produced duplicate
candidates. _normalize_url_for_dedup collapses those to the same key."""
from ssrf_recon.discovery.crawler import _normalize_url_for_dedup


def test_trailing_slash_collapses():
    a = _normalize_url_for_dedup("https://t.example/path")
    b = _normalize_url_for_dedup("https://t.example/path/")
    assert a == b


def test_root_path_keeps_single_slash():
    assert _normalize_url_for_dedup("https://t.example/") == _normalize_url_for_dedup("https://t.example")


def test_query_param_order_collapses():
    a = _normalize_url_for_dedup("https://t.example/x?a=1&b=2")
    b = _normalize_url_for_dedup("https://t.example/x?b=2&a=1")
    assert a == b


def test_fragment_is_dropped():
    a = _normalize_url_for_dedup("https://t.example/x?a=1")
    b = _normalize_url_for_dedup("https://t.example/x?a=1#section")
    assert a == b


def test_host_case_insensitive_but_path_case_sensitive():
    assert _normalize_url_for_dedup("https://T.Example/Path") == _normalize_url_for_dedup("https://t.example/Path")
    assert _normalize_url_for_dedup("https://t.example/Path") != _normalize_url_for_dedup("https://t.example/path")


def test_genuinely_different_urls_stay_distinct():
    a = _normalize_url_for_dedup("https://t.example/x?a=1")
    b = _normalize_url_for_dedup("https://t.example/x?a=2")
    assert a != b
