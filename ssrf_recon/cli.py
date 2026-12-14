"""Command-line entrypoint — three chainable stages, or `run` to do all
three in sequence."""
from __future__ import annotations

from pathlib import Path

import click

from ssrf_recon.confirm.canary import CONTROL_VALUE, run_canary_checks
from ssrf_recon.confirm.httpworkbench import (
    build_raw_response,
    create_instance,
    hostname_for,
    logs_to_findings,
    poll_logs,
)
from ssrf_recon.confirm.oob import (
    build_oob_url,
    match_hits_to_candidates,
    new_correlation_id,
    poll_hits,
)
from ssrf_recon.config import load_config
from ssrf_recon.discovery.burp_sitemap import parse_burp_sitemap
from ssrf_recon.discovery.crawler import discover_spa, introspect_graphql
from ssrf_recon.discovery.url_input import load_url_list
from ssrf_recon.matching.positions import ALL_POSITIONS, build_candidates
from ssrf_recon.output import Candidate, ConfirmedFinding, DiscoveredURL, read_jsonl, write_jsonl
from ssrf_recon.transport.http_client import RateLimiter, build_client, send_candidate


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
              help="Comma-separated: canary,httpworkbench,oob")
@click.option("-o", "--output", "output_path", required=True, type=click.Path())
def confirm_cmd(input_path, mode, output_path):
    """Stage 3: fire non-blind canaries and/or correlated OOB payloads,
    report confirmed findings.

    httpworkbench (recommended) and oob are two independent OOB backends,
    not meant to run together in the same pass — httpworkbench detects
    HTTP+DNS+SMTP and needs no domain of our own (see confirm/httpworkbench.py);
    oob is our own Cloudflare Worker, HTTP-only, requires deploying
    workers/oob_responder.js first (see workers/DEPLOY.md)."""
    cfg = load_config()
    modes = {m.strip() for m in mode.split(",")}
    candidates = [Candidate(**r) for r in read_jsonl(Path(input_path))]

    findings: list[ConfirmedFinding] = []
    client = build_client(cfg)
    limiter = RateLimiter(cfg.request_delay_ms)
    correlation_map: dict[str, dict] = {}
    httpworkbench_map: dict[str, dict] = {}  # instance_id -> candidate dict

    if "httpworkbench" in modes:
        cfg.require_httpworkbench()

    for c in candidates:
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
            httpworkbench_map[instance_id] = {
                "id": c.id, "url": c.url, "method": c.method,
                "position": c.position, "param_name": c.param_name,
            }
            try:
                send_candidate(client, c, f"https://{hostname_for(instance_id)}/")
            except Exception:
                pass

        if "oob" in modes:
            cfg.require_oob()
            corr_id = new_correlation_id()
            correlation_map[corr_id] = {
                "id": c.id, "url": c.url, "method": c.method,
                "position": c.position, "param_name": c.param_name,
            }
            oob_url = build_oob_url(cfg, corr_id)
            try:
                send_candidate(client, c, oob_url)
            except Exception:
                pass

    client.close()

    if "httpworkbench" in modes and httpworkbench_map:
        click.echo(f"fired {len(httpworkbench_map)} httpworkbench payloads; polling each instance...")
        for instance_id, candidate in httpworkbench_map.items():
            logs = poll_logs(cfg, instance_id)
            findings += logs_to_findings(logs, candidate)

    if "oob" in modes and correlation_map:
        click.echo(f"fired {len(correlation_map)} OOB payloads; polling {cfg.oob_host} for hits...")
        hits = poll_hits(cfg)
        findings += match_hits_to_candidates(hits, correlation_map)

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
