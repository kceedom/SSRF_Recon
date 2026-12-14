"""Command-line entrypoint — three chainable stages, or `run` to do all
three in sequence."""
from __future__ import annotations

from pathlib import Path

import click

from ssrf_recon.confirm.canary import CONTROL_VALUE, run_canary_checks
from ssrf_recon.confirm.chunking import DEFAULT_CHUNK_SIZE, chunk_list, group_for_chunking
from ssrf_recon.confirm.httpworkbench import (
    build_raw_response,
    chunk_logs_to_findings,
    create_instance,
    hostname_for,
    logs_to_findings,
    poll_logs,
    value_form_logs_to_findings,
)
from ssrf_recon.confirm.internal_probe import run_internal_probe
from ssrf_recon.confirm.oob import (
    build_oob_url,
    match_hits_to_candidates,
    new_correlation_id,
    poll_hits,
)
from ssrf_recon.confirm.payloads import oob_value_forms
from ssrf_recon.config import load_config
from ssrf_recon.discovery.burp_sitemap import parse_burp_sitemap
from ssrf_recon.discovery.crawler import discover_spa, introspect_graphql
from ssrf_recon.discovery.url_input import load_url_list
from ssrf_recon.matching.positions import ALL_POSITIONS, build_candidates
from ssrf_recon.output import Candidate, ConfirmedFinding, DiscoveredURL, read_jsonl, write_jsonl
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
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
def match_cmd(input_path, positions_csv, wordlist, output_path):
    """Stage 2: name + value-shape matching, plus wordlist brute-force
    injection, across the requested injection positions."""
    cfg = load_config()
    wordlist_path = Path(wordlist) if wordlist else cfg.param_wordlist
    words = _load_wordlist(wordlist_path)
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
        candidates += build_candidates(disc, words, positions, graphql_schema)

    client.close()
    write_jsonl(Path(output_path), candidates)
    click.echo(f"built {len(candidates)} candidates -> {output_path}")


@main.command(name="confirm")
@click.option("--in", "input_path", required=True, type=click.Path(exists=True))
@click.option("--mode", default="canary,httpworkbench",
              help="Comma-separated: canary,httpworkbench,oob,internal_probe")
@click.option("--chunk-size", default=DEFAULT_CHUNK_SIZE, type=int,
              help="Wordlist-bruteforce candidates batched per shared httpworkbench instance (get/post_form/post_json/multipart/header only).")
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
def confirm_cmd(input_path, mode, chunk_size, output_path):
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
    as a confirmed finding."""
    cfg = load_config()
    modes = {m.strip() for m in mode.split(",")}
    candidates = [Candidate(**r) for r in read_jsonl(Path(input_path))]

    findings: list[ConfirmedFinding] = []
    client = build_client(cfg)
    limiter = RateLimiter(cfg.request_delay_ms)
    correlation_map: dict[str, dict] = {}

    if "httpworkbench" in modes:
        cfg.require_httpworkbench()

    chunk_groups = group_for_chunking(candidates) if "httpworkbench" in modes else {}
    chunked_ids = {c.id for members in chunk_groups.values() for c in members}
    individual_candidates = [c for c in candidates if c.id not in chunked_ids]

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
                findings.append(ConfirmedFinding(
                    candidate_id=c.id, url=c.url, method=c.method, position=c.position,
                    param_name=c.param_name, confirmation_type=hit_type,
                    evidence=f"canary fired, matched {hit_type}",
                ))

        if "httpworkbench" in modes:
            instance = create_instance(cfg, build_raw_response(body=f"ssrf-recon:{c.id}"))
            instance_id = instance["id"]
            host = hostname_for(instance_id)
            forms = oob_value_forms(host)
            for _, value in forms:
                try:
                    send_candidate(client, c, value)
                except Exception:
                    pass
            correlation_map[f"hwb:{instance_id}"] = {
                "kind": "forms", "instance_id": instance_id, "forms": forms,
                "candidate": {"id": c.id, "url": c.url, "method": c.method,
                              "position": c.position, "param_name": c.param_name},
            }

        if "oob" in modes:
            cfg.require_oob()
            corr_id = new_correlation_id()
            correlation_map[corr_id] = {
                "kind": "legacy_oob",
                "id": c.id, "url": c.url, "method": c.method,
                "position": c.position, "param_name": c.param_name,
            }
            oob_url = build_oob_url(cfg, corr_id)
            try:
                send_candidate(client, c, oob_url)
            except Exception:
                pass

        if "internal_probe" in modes:
            findings += run_internal_probe(client, c)

    chunk_fire_map: list[tuple[str, list[Candidate]]] = []
    if "httpworkbench" in modes:
        for (_url, _method, _position), members in chunk_groups.items():
            for batch in chunk_list(members, chunk_size):
                limiter.wait()
                instance = create_instance(cfg, build_raw_response(body="ssrf-recon:chunk"))
                instance_id = instance["id"]
                host = hostname_for(instance_id)
                payloads = {c.id: f"https://{host}/p/{c.id}" for c in batch}
                try:
                    send_chunk(client, batch, payloads)
                except Exception:
                    pass
                chunk_fire_map.append((instance_id, batch))

    client.close()

    for key, entry in correlation_map.items():
        if entry.get("kind") == "forms":
            logs = poll_logs(cfg, entry["instance_id"])
            findings += value_form_logs_to_findings(logs, entry["candidate"], entry["forms"])

    if chunk_fire_map:
        n_requests = len(chunk_fire_map)
        n_candidates = sum(len(b) for _, b in chunk_fire_map)
        click.echo(f"chunked {n_candidates} bruteforce candidates into {n_requests} requests (chunk size {chunk_size}); polling...")
        for instance_id, batch in chunk_fire_map:
            logs = poll_logs(cfg, instance_id)
            if logs:
                findings += chunk_logs_to_findings(logs, [
                    {"id": c.id, "url": c.url, "method": c.method,
                     "position": c.position, "param_name": c.param_name}
                    for c in batch
                ])

    if "oob" in modes:
        legacy = {k: v for k, v in correlation_map.items() if v.get("kind") == "legacy_oob"}
        if legacy:
            click.echo(f"fired {len(legacy)} OOB payloads; polling {cfg.oob_host} for hits...")
            hits = poll_hits(cfg)
            findings += match_hits_to_candidates(hits, legacy)

    write_jsonl(Path(output_path), findings)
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
