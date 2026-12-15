"""Command-line entrypoint — three chainable stages, or `run` to do all
three in sequence."""
from __future__ import annotations

import json
from pathlib import Path

import click

from ssrf_recon.confirm.canary import CONTROL_VALUE, run_canary_checks
from ssrf_recon.confirm.chunking import DEFAULT_CHUNK_SIZE, chunk_list, group_for_chunking
from ssrf_recon.confirm.content_type_guess import build_response_body, guess_content_type
from ssrf_recon.confirm.httpworkbench import (
    build_raw_response,
    chunk_logs_to_findings,
    create_instance,
    hostname_for,
    poll_logs,
    value_form_logs_to_findings,
)
from ssrf_recon.confirm.internal_probe import run_internal_probe
from ssrf_recon.confirm.oob import (
    build_oob_url,
    match_hits_to_candidates,
    new_correlation_id,
    poll_hits,
    value_form_urls,
)
from ssrf_recon.confirm.payloads import oob_value_forms
from ssrf_recon.config import load_config
from ssrf_recon.discovery.burp_sitemap import parse_burp_sitemap
from ssrf_recon.discovery.crawler import discover_spa, introspect_graphql
from ssrf_recon.discovery.url_input import load_url_list
from ssrf_recon.matching.positions import ALL_POSITIONS, build_candidates
from ssrf_recon.output import (
    Candidate,
    ConfirmedFinding,
    DiscoveredURL,
    append_jsonl,
    read_jsonl,
    truncate_jsonl,
    write_jsonl,
)
from ssrf_recon.recon.host_probe import probe_hosts, results_to_payload_entries
from ssrf_recon.transport.http_client import RateLimiter, build_client, send_candidate, send_chunk


def _load_wordlist(path: Path) -> list[str]:
    words = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                words.append(line)
    return words


@click.group()
def main():
    """ssrf-recon — framework-agnostic SSRF discovery."""


@main.command()
@click.option("--crawl", "crawl_url", help="Start URL to crawl (static + JS + headless + embedded-state).")
@click.option("--burp-sitemap", "sitemap_path", type=click.Path(exists=True), help="Burp sitemap XML export.")
@click.option("--urls", "urls_path", type=click.Path(exists=True), help="Flat URL list (gau/waybackurls/manual).")
@click.option("--no-headless", is_flag=True, help="Skip the Playwright dynamic crawl.")
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
def discover(crawl_url, sitemap_path, urls_path, no_headless, output_path):
    """Stage 1: produce a deduplicated DiscoveredURL list."""
    cfg = load_config()
    results: list[DiscoveredURL] = []

    if crawl_url:
        client = build_client(cfg)
        results += discover_spa(client, crawl_url, use_headless=not no_headless)
        client.close()
    if sitemap_path:
        results += parse_burp_sitemap(Path(sitemap_path))
    if urls_path:
        results += load_url_list(Path(urls_path))

    if not results:
        raise click.UsageError("Provide at least one of --crawl, --burp-sitemap, --urls")

    # WS-sourced entries are a signal for manual follow-up, not an HTTP
    # request the matching/confirm stages know how to inject into.
    results = [r for r in results if r.method != "WS"]

    write_jsonl(Path(output_path), results)
    click.echo(f"discovered {len(results)} URLs -> {output_path}")


@main.command(name="match")
@click.option("--in", "input_path", required=True, type=click.Path(exists=True))
@click.option("--positions", "positions_csv", default=",".join(ALL_POSITIONS))
@click.option("--wordlist", type=click.Path(exists=True))
@click.option("--header-wordlist", "header_wordlist_path", type=click.Path(exists=True),
              help="One header NAME per line (# comments ignored) for the 'header' injection "
                   "position's brute-force. Defaults to the bundled 39-name curated list "
                   "(wordlists/header_names.txt). For an exhaustive run, point this at a larger "
                   "file -- e.g. SecLists' http-request-headers-fields-large.txt (1172 names) or "
                   "BurpSuite-ParamMiner/lowercase-headers (1102 names) -- confirmed through the "
                   "same OOB chunking as every other wordlist-bruteforce position, so a huge list "
                   "is still correlated per-candidate, not just thrown at the target blind.")
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
def match_cmd(input_path, positions_csv, wordlist, header_wordlist_path, output_path):
    """Stage 2: name + value-shape matching, plus wordlist brute-force
    injection, across the requested injection positions."""
    cfg = load_config()
    wordlist_path = Path(wordlist) if wordlist else cfg.param_wordlist
    words = _load_wordlist(wordlist_path)
    header_words = _load_wordlist(Path(header_wordlist_path) if header_wordlist_path else cfg.header_wordlist)
    positions = [p.strip() for p in positions_csv.split(",") if p.strip()]

    candidates: list[Candidate] = []
    client = build_client(cfg)
    schema_cache: dict[str, dict | None] = {}

    for record in read_jsonl(Path(input_path)):
        disc = DiscoveredURL(**record)
        graphql_schema = None
        if "graphql_var" in positions and "graphql" in disc.url.lower():
            if disc.url not in schema_cache:
                schema_cache[disc.url] = introspect_graphql(client, disc.url)
            graphql_schema = schema_cache[disc.url]
        candidates += build_candidates(disc, words, positions, graphql_schema, header_words)

    client.close()
    write_jsonl(Path(output_path), candidates)
    click.echo(f"built {len(candidates)} candidates -> {output_path}")


@main.command(name="probe-hosts")
@click.option("--in", "hosts_path", required=True, type=click.Path(exists=True),
              help="One hostname per line (# comments ignored) -- e.g. a subdomain-enum output.")
@click.option("--ports", "ports_csv", default="443,80")
@click.option("--timeout", default=3.0, type=float)
@click.option("--concurrency", default=50, type=int)
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
@click.option("--emit-payloads", "payloads_path", type=click.Path(),
              help="Also write public_unreachable hosts as (label, value, headers) JSONL, "
                   "ready for confirm's --extra-payloads.")
def probe_hosts_cmd(hosts_path, ports_csv, timeout, concurrency, output_path, payloads_path):
    """Generalized assetnote/surf technique (see recon/host_probe.py):
    classify a hostname list into private / public_unreachable /
    public_reachable, so public_unreachable addresses -- ones that look
    like a normal public IP but refuse connections from here -- become
    SSRF payload candidates BEFORE you even have a confirmed SSRF.
    Target-agnostic: works on any hostname list, any target."""
    ports = tuple(int(p.strip()) for p in ports_csv.split(",") if p.strip())
    hosts = _load_wordlist(Path(hosts_path))

    results = probe_hosts(hosts, ports=ports, timeout=timeout, concurrency=concurrency)
    write_jsonl(Path(output_path), results)

    by_class: dict[str, int] = {}
    for r in results:
        by_class[r.classification] = by_class.get(r.classification, 0) + 1
    click.echo(f"probed {len(hosts)} hosts -> {output_path}: " +
               ", ".join(f"{k}={v}" for k, v in sorted(by_class.items())))

    if payloads_path:
        entries = results_to_payload_entries(results)
        with open(payloads_path, "w", encoding="utf-8") as fh:
            for label, value, headers in entries:
                fh.write(json.dumps({"label": label, "value": value, "headers": headers}) + "\n")
        click.echo(f"{len(entries)} payload entries -> {payloads_path}")


@main.command(name="confirm")
@click.option("--in", "input_path", required=True, type=click.Path(exists=True))
@click.option("--mode", default="canary,httpworkbench",
              help="Comma-separated: canary,httpworkbench,oob,internal_probe")
@click.option("--chunk-size", default=DEFAULT_CHUNK_SIZE, type=int,
              help="Wordlist-bruteforce candidates batched per shared httpworkbench instance (get/post_form/post_json/multipart/header only).")
@click.option("--phase", type=click.Choice(["both", "individual", "chunks"]), default="both",
              help="Run only the individual-candidate battery or only the chunked bruteforce "
                   "pass. Added 2026-12-14: httpworkbench's Beta plan has a hard 300-instance "
                   "account-wide cap, and a real target's (individual count + chunk-group count) "
                   "can exceed it even at --chunk-size's largest useful setting (chunk-group count "
                   "is a floor independent of chunk size). Run each phase in its own pass, "
                   "clearing instances between them, to stay under the cap; merge the two output "
                   "files afterward.")
@click.option("--extra-payloads", "extra_payloads_path", type=click.Path(exists=True),
              help="JSONL from probe-hosts --emit-payloads ({label, value, headers} per line) "
                   "-- merged into internal_probe's battery alongside the static list.")
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
def confirm_cmd(input_path, mode, chunk_size, phase, extra_payloads_path, output_path):
    """Stage 3: fire non-blind canaries and/or correlated OOB payloads,
    report confirmed findings.

    httpworkbench (recommended) and oob are two independent OOB backends,
    not meant to run together in the same pass — httpworkbench detects
    HTTP+DNS+SMTP and needs no domain of our own (see confirm/httpworkbench.py);
    oob is our own Cloudflare Worker, HTTP-only, requires deploying
    workers/oob_responder.js first (see workers/DEPLOY.md).

    Under httpworkbench, two distinct firing strategies run automatically,
    added 2026-12-14 after a raw-source re-audit of the 8 originally
    reviewed tools showed this tool was position-rich but payload-poor —
    see confirm/payloads.py's module docstring:

      - real name/value-shape matches and one-off path/host_header
        candidates get the full oob_value_forms() battery (bare hostname,
        http/https scheme, explicit port, trailing dot, userinfo prefix) —
        6 requests against ONE shared instance, one poll, path-based
        attribution.
      - wordlist-bruteforce get/post_form/post_json/multipart/header
        candidates (the large-volume set) are grouped by (url, method,
        position) and chunked into --chunk-size per shared instance —
        see confirm/chunking.py. Each candidate keeps a distinguishable
        /p/<id> path on the shared hostname so one poll disambiguates
        exactly which candidate(s) fired, no second pass needed.

    internal_probe (opt-in, separate from httpworkbench) fires the static
    loopback/cloud-metadata battery (confirm/internal_probe.py) against
    the same small "individual" candidate set — explicitly lower-confidence,
    response-differential only, reported as internal_probe_candidate, never
    as a confirmed finding.

    Findings are appended to --output as soon as each one is confirmed,
    not collected and written once at the end — a long chunked run (the
    whole point of --chunk-size) can be thousands of requests, and a
    write-once design loses everything already fired if anything kills
    the run partway (found 2026-12-14: an httpworkbench instance-quota
    wall did exactly this)."""
    cfg = load_config()
    modes = {m.strip() for m in mode.split(",")}
    candidates = [Candidate(**r) for r in read_jsonl(Path(input_path))]
    out_path = Path(output_path)
    truncate_jsonl(out_path)

    extra_payloads: list[tuple[str, str, dict[str, str]]] = []
    if extra_payloads_path:
        for row in read_jsonl(Path(extra_payloads_path)):
            extra_payloads.append((row["label"], row["value"], row.get("headers", {})))

    findings: list[ConfirmedFinding] = []

    def emit(finding: ConfirmedFinding) -> None:
        findings.append(finding)
        append_jsonl(out_path, finding)

    client = build_client(cfg)
    limiter = RateLimiter(cfg.request_delay_ms)

    if "httpworkbench" in modes:
        cfg.require_httpworkbench()
    if "oob" in modes:
        cfg.require_oob()

    chunkable = "httpworkbench" in modes or "oob" in modes
    chunk_groups = group_for_chunking(candidates) if chunkable else {}
    chunked_ids = {c.id for members in chunk_groups.values() for c in members}
    individual_candidates = [c for c in candidates if c.id not in chunked_ids]

    # oob's correlation ids are all served by one shared Worker/KV store
    # (no per-instance quota, unlike httpworkbench) -- polled fully after
    # each fire and cross-referenced only against this run's own map, with
    # emitted findings deduped so repeated polls of the same KV data don't
    # double-report.
    oob_map: dict[str, dict] = {}
    oob_emitted: set[tuple[str, str]] = set()

    def poll_and_emit_oob() -> None:
        if not oob_map:
            return
        hits = poll_hits(cfg)
        for finding in match_hits_to_candidates(hits, oob_map):
            key = (finding.candidate_id, finding.confirmation_type)
            if key not in oob_emitted:
                oob_emitted.add(key)
                emit(finding)

    if phase == "chunks":
        individual_candidates = []

    for c in individual_candidates:
        limiter.wait()

        if "canary" in modes:
            try:
                baseline = send_candidate(client, c, CONTROL_VALUE)
            except Exception:
                baseline = None
            try:
                resp = send_candidate(client, c, cfg.canary_url)
                hits = run_canary_checks(resp, cfg, baseline)
            except Exception:
                hits = []
            for hit_type in hits:
                emit(ConfirmedFinding(
                    candidate_id=c.id, url=c.url, method=c.method, position=c.position,
                    param_name=c.param_name, confirmation_type=hit_type,
                    evidence=f"canary fired, matched {hit_type}",
                ))

        if "httpworkbench" in modes:
            ct = guess_content_type(c.param_name, c.url)
            body = build_response_body(ct, f"ssrf-recon:{c.id}")
            instance = create_instance(cfg, build_raw_response(content_type=ct, body=body))
            instance_id = instance["id"]
            host = hostname_for(instance_id)
            forms = oob_value_forms(host)
            for _, value in forms:
                try:
                    send_candidate(client, c, value)
                except Exception:
                    pass
            candidate_dict = {"id": c.id, "url": c.url, "method": c.method,
                               "position": c.position, "param_name": c.param_name}
            logs = poll_logs(cfg, instance_id)
            for finding in value_form_logs_to_findings(logs, candidate_dict, forms):
                emit(finding)

        if "oob" in modes:
            candidate_dict = {"id": c.id, "url": c.url, "method": c.method,
                               "position": c.position, "param_name": c.param_name}
            for label, corr_id, url in value_form_urls(cfg):
                oob_map[corr_id] = {"candidate": candidate_dict, "label": label}
                try:
                    send_candidate(client, c, url)
                except Exception:
                    pass
            poll_and_emit_oob()

        if "internal_probe" in modes:
            for finding in run_internal_probe(client, c, extra_payloads=extra_payloads):
                emit(finding)

    if chunk_groups and phase != "individual":
        backend = "httpworkbench" if "httpworkbench" in modes else "oob"
        n_candidates = len(chunked_ids)
        n_chunks = sum(len(chunk_list(m, chunk_size)) for m in chunk_groups.values())
        click.echo(f"chunking {n_candidates} bruteforce candidates into {n_chunks} requests "
                   f"(chunk size {chunk_size}, backend {backend})")

        for (_url, _method, _position), members in chunk_groups.items():
            for batch in chunk_list(members, chunk_size):
                limiter.wait()

                if backend == "httpworkbench":
                    # One instance serves the whole batch, so there's no
                    # single param_name to guess from -- the shared URL
                    # is the only signal available across all members.
                    ct = guess_content_type("", _url)
                    body = build_response_body(ct, "ssrf-recon:chunk")
                    instance = create_instance(cfg, build_raw_response(content_type=ct, body=body))
                    instance_id = instance["id"]
                    host = hostname_for(instance_id)
                    payloads = {c.id: f"https://{host}/p/{c.id}" for c in batch}
                    try:
                        send_chunk(client, batch, payloads)
                    except Exception:
                        pass
                    logs = poll_logs(cfg, instance_id)
                    if logs:
                        batch_dicts = [{"id": c.id, "url": c.url, "method": c.method,
                                         "position": c.position, "param_name": c.param_name}
                                        for c in batch]
                        for finding in chunk_logs_to_findings(logs, batch_dicts):
                            emit(finding)
                else:
                    payloads = {}
                    for c in batch:
                        corr_id = new_correlation_id()
                        payloads[c.id] = build_oob_url(cfg, corr_id)
                        oob_map[corr_id] = {
                            "candidate": {"id": c.id, "url": c.url, "method": c.method,
                                          "position": c.position, "param_name": c.param_name},
                            "label": None,
                        }
                    try:
                        send_chunk(client, batch, payloads)
                    except Exception:
                        pass
                    poll_and_emit_oob()

    if "oob" in modes:
        poll_and_emit_oob()  # final catch-all poll for anything that landed late

    client.close()
    click.echo(f"{len(findings)} confirmed findings -> {output_path}")


@main.command(name="run")
@click.option("--crawl", "crawl_url", required=True)
@click.option("--positions", "positions_csv", default=",".join(ALL_POSITIONS))
@click.option("--mode", default="canary,httpworkbench")
@click.option("--no-headless", is_flag=True)
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
@click.pass_context
def run_cmd(ctx, crawl_url, positions_csv, mode, no_headless, output_path):
    """All three stages in sequence; intermediate files are written
    alongside the final output for inspection."""
    base = Path(output_path)
    urls_out = base.with_name(base.stem + ".urls.jsonl")
    candidates_out = base.with_name(base.stem + ".candidates.jsonl")

    ctx.invoke(discover, crawl_url=crawl_url, sitemap_path=None, urls_path=None,
               no_headless=no_headless, output_path=str(urls_out))
    ctx.invoke(match_cmd, input_path=str(urls_out), positions_csv=positions_csv,
               wordlist=None, output_path=str(candidates_out))
    ctx.invoke(confirm_cmd, input_path=str(candidates_out), mode=mode, output_path=output_path)


if __name__ == "__main__":
    main()
