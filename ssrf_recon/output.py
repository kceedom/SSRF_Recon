"""JSONL record schemas shared across discover / match / confirm stages.

The "classes"/"priority" fields intentionally mirror the operation-candidates.jsonl
convention used downstream by recon pipelines that want to ingest these results
alongside other vulnerability-class candidates.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator


@dataclass
class DiscoveredURL:
    url: str
    method: str = "GET"
    source: str = "unknown"  # static_html | js_bundle | headless | embedded_state | sitemap | url_list | graphql | websocket
    body: str | None = None
    content_type: str | None = None
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class Candidate:
    """A single (url, position, param) combination worth sending a payload to."""

    id: str
    url: str
    method: str
    position: str  # path | host_header | header | get | post_form | post_json | graphql_var | multipart
    param_name: str
    original_value: str | None
    match_reasons: list[str]  # e.g. ["name_match:url", "value_shape:absolute_url"]
    headers: dict[str, str] = field(default_factory=dict)
    body_template: str | None = None  # raw body with {{PAYLOAD}} placeholder, for post_* positions


@dataclass
class HostProbeResult:
    """One host's result from recon/host_probe.py's connectivity-fingerprint
    sweep (ssrf-recon probe-hosts) -- the generalized, target-agnostic
    version of assetnote/surf's "external vs internal SSRF candidate" split,
    added 2026-12-14. See host_probe.py's module docstring for the full
    mechanism and what's different from surf's 3-years-stale approach."""

    host: str
    resolved_ips: list[str]
    classification: str  # no_dns | private | public_unreachable | public_reachable
    cdn_suspected: bool = False
    cdn_signal: str | None = None
    detail: str = ""


@dataclass
class ConfirmedFinding:
    candidate_id: str
    url: str
    method: str
    position: str
    param_name: str
    confirmation_type: str  # canary_text | canary_image | canary_redirect | oob_http | oob_dns
    evidence: str
    classes: list[str] = field(default_factory=lambda: ["ssrf"])
    priority: str = "high"


def write_jsonl(path: Path, records: list[Any]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(asdict(r), ensure_ascii=False) + "\n")


def truncate_jsonl(path: Path) -> None:
    """Start (or restart) an incremental-write output file — see
    append_jsonl. Separate from write_jsonl because a long confirm run
    (chunked, thousands of requests) that crashes partway through should
    not lose every finding fired before the crash, which write_jsonl's
    write-once-at-the-end design did (found 2026-12-14 when an httpworkbench
    quota wall killed a live run after ~74 instances with nothing on disk)."""
    open(path, "w", encoding="utf-8").close()


def append_jsonl(path: Path, record: Any) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(asdict(record), ensure_ascii=False) + "\n")
        fh.flush()


def read_jsonl(path: Path) -> Iterator[dict]:
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)
