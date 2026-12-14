"""Tests for the 2026-12-14 Cloudflare-Worker-backend fallback path added
when httpworkbench's Beta plan hit its 300-instance cap mid-validation:
value_form_urls() (the Worker-backend equivalent of
confirm/payloads.py:oob_value_forms), the label-aware match_hits_to_candidates,
and the incremental-write helpers that stop a long chunked run from losing
everything on a mid-run crash."""
import json

from ssrf_recon.confirm.oob import match_hits_to_candidates, new_correlation_id, value_form_urls
from ssrf_recon.config import Config
from ssrf_recon.output import ConfirmedFinding, append_jsonl, read_jsonl, truncate_jsonl


def _cfg():
    return Config(oob_host="oob.example.workers.dev")


def test_value_form_urls_five_forms_distinct_correlation_ids():
    forms = value_form_urls(_cfg())
    assert len(forms) == 5
    ids = [cid for _, cid, _ in forms]
    assert len(ids) == len(set(ids))  # every form gets its own id
    labels = [label for label, _, _ in forms]
    assert "bare_hostname" not in labels  # Worker backend can't see DNS-only


def test_value_form_urls_schemes_and_shapes():
    forms = value_form_urls(_cfg())
    by_label = {label: url for label, _, url in forms}
    assert by_label["http_scheme"].startswith("http://oob.example.workers.dev/c/")
    assert by_label["https_scheme"].startswith("https://oob.example.workers.dev/c/")
    assert ":443/" in by_label["explicit_port"]
    assert "workers.dev./c/" in by_label["trailing_dot"]
    assert "https://x@oob.example.workers.dev/c/" in by_label["userinfo_prefix"]


def test_match_hits_to_candidates_legacy_plain_candidate_dict():
    candidate = {"id": "a", "url": "https://t.example/x", "method": "GET",
                 "position": "get", "param_name": "url"}
    hits = [{"correlation_id": "cid1", "timestamp": "t1", "client_ip": "1.2.3.4"}]
    findings = match_hits_to_candidates(hits, {"cid1": candidate})
    assert len(findings) == 1
    assert findings[0].confirmation_type == "oob_http"


def test_match_hits_to_candidates_labeled_entry_includes_form_in_type():
    candidate = {"id": "a", "url": "https://t.example/x", "method": "GET",
                 "position": "get", "param_name": "url"}
    hits = [{"correlation_id": "cid1", "timestamp": "t1", "client_ip": "1.2.3.4"}]
    entry = {"cid1": {"candidate": candidate, "label": "trailing_dot"}}
    findings = match_hits_to_candidates(hits, entry)
    assert len(findings) == 1
    assert findings[0].confirmation_type == "oob_http_form_trailing_dot"
    assert "form=trailing_dot" in findings[0].evidence


def test_incremental_write_survives_a_simulated_crash(tmp_path):
    out = tmp_path / "confirmed.jsonl"
    truncate_jsonl(out)
    f1 = ConfirmedFinding(candidate_id="a", url="u", method="GET", position="get",
                           param_name="x", confirmation_type="oob_http", evidence="e1")
    append_jsonl(out, f1)
    # simulate a crash right here -- nothing after this line runs
    rows = list(read_jsonl(out))
    assert len(rows) == 1
    assert rows[0]["candidate_id"] == "a"
