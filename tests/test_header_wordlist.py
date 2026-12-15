"""Tests for the 'header' injection position's wordlist brute-force -- added
2026-12-15 after a bookmark review showed our header-name coverage (7
hardcoded names) was far smaller than a real header-discovery pass needs.
Replaces the hardcoded list with a loadable wordlist (default: the bundled
39-name wordlists/header_names.txt, overridable via --header-wordlist to
point at a much larger file, e.g. SecLists' fields-large.txt)."""
from ssrf_recon.matching.positions import (
    HEADER_INJECTION_CANDIDATES,
    build_candidates,
    inject_wordlist,
)
from ssrf_recon.output import DiscoveredURL


def _disc():
    return DiscoveredURL(url="https://t.example/api/resource", method="GET")


def test_inject_wordlist_defaults_to_hardcoded_fallback_when_no_header_wordlist_given():
    candidates = inject_wordlist(_disc(), wordlist=[], positions=["header"])
    header_names = {c.param_name for c in candidates}
    assert header_names == set(HEADER_INJECTION_CANDIDATES)


def test_inject_wordlist_uses_custom_header_wordlist_when_given():
    custom = ["X-Totally-Custom-Header", "X-Another-One"]
    candidates = inject_wordlist(_disc(), wordlist=[], positions=["header"], header_wordlist=custom)
    header_names = {c.param_name for c in candidates}
    assert header_names == set(custom)
    # the old hardcoded fallback must NOT leak in when a real wordlist is given
    assert "X-Forwarded-For" not in header_names


def test_inject_wordlist_custom_header_wordlist_can_be_larger_than_fallback():
    big = [f"X-Fuzz-Header-{i}" for i in range(200)]
    candidates = inject_wordlist(_disc(), wordlist=[], positions=["header"], header_wordlist=big)
    assert len(candidates) == 200


def test_header_candidates_carry_the_placeholder_in_their_own_header():
    custom = ["X-Custom-Probe"]
    candidates = inject_wordlist(_disc(), wordlist=[], positions=["header"], header_wordlist=custom)
    assert len(candidates) == 1
    c = candidates[0]
    assert c.position == "header"
    assert c.headers == {"X-Custom-Probe": "{{PAYLOAD}}"}


def test_build_candidates_threads_header_wordlist_through():
    custom = ["X-End-To-End-Test"]
    candidates = build_candidates(_disc(), wordlist=[], positions=["header"], header_wordlist=custom)
    header_names = {c.param_name for c in candidates if c.position == "header"}
    assert header_names == {"X-End-To-End-Test"}


def test_non_header_positions_unaffected_by_header_wordlist():
    custom = ["X-Should-Not-Appear-As-A-Param"]
    candidates = inject_wordlist(_disc(), wordlist=["foo"], positions=["get"], header_wordlist=custom)
    assert all(c.position == "get" for c in candidates)
    assert all(c.param_name != "X-Should-Not-Appear-As-A-Param" for c in candidates)


def test_bundled_header_wordlist_loads_and_is_larger_than_old_hardcoded_list():
    from ssrf_recon.config import DEFAULT_HEADER_WORDLIST

    assert DEFAULT_HEADER_WORDLIST.exists()
    names = [
        line.strip()
        for line in DEFAULT_HEADER_WORDLIST.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(names) > len(HEADER_INJECTION_CANDIDATES)
    assert "X-Forwarded-For" in names
