"""Static internal-target battery (loopback, cloud metadata, encoded
forms — see confirm/payloads.py:INTERNAL_TARGET_PAYLOADS). These values
don't correlate via OOB — we don't own 127.0.0.1 or 169.254.169.254 — so
a "hit" here is a response-differential signal only: does this payload's
response differ from an obviously-unreachable control's response?

Deliberately conservative and explicitly lower-confidence than an OOB or
canary hit (Rule 6, POC or GTFO): the only signal checked is a STATUS
CODE difference from the control. Content-length is recorded as
informational evidence but does not gate the finding on its own — body
size varies for all kinds of reasons unrelated to SSRF, and a
differential detector this naive would otherwise be a false-positive
generator on the scale of the canary_image bug fixed 2026-12-14 (see
confirm/canary.py's CORRECTION note). Every finding from this module
carries confirmation_type == "internal_probe_candidate" specifically so
nothing downstream mistakes it for a confirmed hit without a human
looking at the actual response.
"""
from __future__ import annotations

import httpx

from ssrf_recon.confirm.payloads import INTERNAL_TARGET_PAYLOADS
from ssrf_recon.output import ConfirmedFinding
from ssrf_recon.transport.http_client import send_candidate

CONTROL_URL = "http://ssrf-recon-control-nonexistent-xyz123.invalid/"


def run_internal_probe(
    client: httpx.Client, candidate,
    extra_payloads: list[tuple[str, str, dict[str, str]]] | None = None,
) -> list[ConfirmedFinding]:
    """extra_payloads (added 2026-12-14): target-specific addresses from
    recon/host_probe.py's probe-hosts command, same (label, value,
    extra_headers) shape as INTERNAL_TARGET_PAYLOADS -- merged in rather
    than replacing the static list, since both are worth trying."""
    try:
        control_resp = send_candidate(client, candidate, CONTROL_URL)
    except Exception:
        control_resp = None

    findings: list[ConfirmedFinding] = []
    for label, value, extra_headers in INTERNAL_TARGET_PAYLOADS + (extra_payloads or []):
        try:
            resp = send_candidate(client, candidate, value, extra_headers=extra_headers or None)
        except Exception:
            continue

        control_status = control_resp.status_code if control_resp is not None else None
        if control_status is None or resp.status_code == control_status:
            continue  # no differential signal — same outcome as the control

        control_len = len(control_resp.content) if control_resp is not None else None
        findings.append(ConfirmedFinding(
            candidate_id=candidate.id, url=candidate.url, method=candidate.method,
            position=candidate.position, param_name=candidate.param_name,
            confirmation_type="internal_probe_candidate",
            evidence=(
                f"internal target '{label}' ({value})"
                + (f" [paired headers: {extra_headers}]" if extra_headers else "")
                + f" -> status {resp.status_code}, "
                f"{len(resp.content)} bytes; control -> status {control_status}, "
                f"{control_len} bytes. NOT a confirmed finding — status differs from "
                f"control, needs manual verification of actual reachability."
            ),
        ))
    return findings
