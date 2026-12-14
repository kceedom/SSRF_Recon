"""Tests for the 2026-12-14 payload-library gap fix: value-form variety
(confirm/payloads.py), request chunking (confirm/chunking.py,
matching/positions.py:build_chunked_request), and the path-based
attribution that makes a shared instance's logs disambiguate correctly
(confirm/httpworkbench.py)."""
from ssrf_recon.confirm.chunking import chunk_list, group_for_chunking
from ssrf_recon.confirm.httpworkbench import (
    chunk_logs_to_findings,
    path_to_label,
    value_form_logs_to_findings,
)
from ssrf_recon.confirm.payloads import INTERNAL_TARGET_PAYLOADS, oob_value_forms
from ssrf_recon.matching.positions import build_chunked_request
from ssrf_recon.output import Candidate


def _cand(id_, position="get", url="https://t.example/x", method="GET", param_name="p", reasons=None):
    return Candidate(
        id=id_, url=url, method=method, position=position, param_name=param_name,
        original_value=None, match_reasons=reasons if reasons is not None else ["wordlist_bruteforce"],
    )


def test_oob_value_forms_all_resolve_to_same_host():
    forms = oob_value_forms("abc123.instances.httpworkbench.com")
    assert len(forms) == 6
    for _, value in forms:
        assert "abc123.instances.httpworkbench.com" in value


def test_internal_target_payloads_nonempty_and_labeled():
    assert len(INTERNAL_TARGET_PAYLOADS) >= 10
    labels = [label for label, _, _ in INTERNAL_TARGET_PAYLOADS]
    assert len(labels) == len(set(labels))  # no duplicate labels


def test_gcp_and_azure_metadata_use_correct_paths_and_headers():
    by_label = {label: (value, headers) for label, value, headers in INTERNAL_TARGET_PAYLOADS}
    gcp_value, gcp_headers = by_label["gcp_metadata"]
    assert "/computeMetadata/v1/" in gcp_value
    assert gcp_headers == {"Metadata-Flavor": "Google"}

    azure_value, azure_headers = by_label["azure_metadata"]
    assert "/metadata/instance" in azure_value
    assert azure_headers == {"Metadata": "true"}

    # AWS/Alibaba keep their own distinct path shape, no header needed
    aws_value, aws_headers = by_label["aws_imds_v1"]
    assert "/latest/meta-data/" in aws_value
    assert aws_headers == {}


def test_group_for_chunking_only_takes_bruteforce_chunkable_positions():
    candidates = [
        _cand("a", position="get"),
        _cand("b", position="get"),
        _cand("c", position="path", reasons=["wordlist_bruteforce"]),  # not chunkable
        _cand("d", position="get", reasons=["name:url"]),              # real match, not bruteforce
    ]
    groups = group_for_chunking(candidates)
    assert len(groups) == 1
    ((url, method, position), members), = groups.items()
    assert {c.id for c in members} == {"a", "b"}


def test_chunk_list_splits_evenly_and_remainder():
    assert chunk_list(list(range(25)), size=10) == [
        list(range(0, 10)), list(range(10, 20)), list(range(20, 25)),
    ]


def test_build_chunked_request_get_sets_all_params_distinctly():
    candidates = [_cand("a", param_name="url"), _cand("b", param_name="target")]
    payloads = {"a": "https://host/p/a", "b": "https://host/p/b"}
    req = build_chunked_request(candidates, payloads)
    assert "url=https://host/p/a" in req["url"]
    assert "target=https://host/p/b" in req["url"]


def test_build_chunked_request_post_json_combines_fields():
    candidates = [_cand("a", position="post_json", param_name="webhook"),
                  _cand("b", position="post_json", param_name="callback")]
    payloads = {"a": "https://host/p/a", "b": "https://host/p/b"}
    req = build_chunked_request(candidates, payloads)
    import json
    body = json.loads(req["content"])
    assert body == {"webhook": "https://host/p/a", "callback": "https://host/p/b"}


def test_build_chunked_request_rejects_non_chunkable_position():
    import pytest
    candidates = [_cand("a", position="path")]
    try:
        build_chunked_request(candidates, {"a": "x"})
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_path_to_label_extracts_path_from_raw_request():
    raw = "GET /v/http_scheme HTTP/1.1\r\nHost: abc.instances.httpworkbench.com\r\n\r\n"
    assert path_to_label(raw) == "/v/http_scheme"


def test_path_to_label_returns_none_for_bare_root():
    raw = "GET / HTTP/1.1\r\nHost: abc.instances.httpworkbench.com\r\n\r\n"
    assert path_to_label(raw) is None


def test_value_form_logs_to_findings_attributes_by_path():
    candidate = {"id": "a", "url": "https://t.example/x", "method": "GET",
                 "position": "get", "param_name": "url"}
    forms = oob_value_forms("abc.instances.httpworkbench.com")
    logs = [{"type": "http", "timestamp": "t1", "address": "1.2.3.4",
             "raw": "GET /v/https_scheme HTTP/1.1\r\n\r\n"}]
    findings = value_form_logs_to_findings(logs, candidate, forms)
    assert len(findings) == 1
    assert "https_scheme" in findings[0].confirmation_type


def test_chunk_logs_to_findings_attributes_by_candidate_path():
    chunk = [
        {"id": "a", "url": "https://t.example/x", "method": "GET", "position": "get", "param_name": "url"},
        {"id": "b", "url": "https://t.example/x", "method": "GET", "position": "get", "param_name": "target"},
    ]
    logs = [{"type": "http", "timestamp": "t1", "address": "1.2.3.4",
             "raw": "GET /p/b HTTP/1.1\r\n\r\n"}]
    findings = chunk_logs_to_findings(logs, chunk)
    assert len(findings) == 1
    assert findings[0].candidate_id == "b"
    assert findings[0].param_name == "target"


def test_chunk_logs_to_findings_marks_unmatched_hit_as_ambiguous_for_whole_chunk():
    chunk = [
        {"id": "a", "url": "https://t.example/x", "method": "GET", "position": "get", "param_name": "url"},
        {"id": "b", "url": "https://t.example/x", "method": "GET", "position": "get", "param_name": "target"},
    ]
    logs = [{"type": "dns", "timestamp": "t1", "address": "1.2.3.4", "raw": "QNAME abc.instances..."}]
    findings = chunk_logs_to_findings(logs, chunk)
    assert len(findings) == 2  # ambiguous -- reported against every member, not guessed
    assert all("ambiguous" in f.confirmation_type for f in findings)
