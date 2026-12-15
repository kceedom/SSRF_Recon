"""Turns a DiscoveredURL into a list of Candidates — every (position, param)
combination worth a payload. Two independent tracks, used together:

  1. match_existing_*  — name + value-shape heuristics against params the
     request already has (query string, form body, JSON body — recursively)
  2. inject_wordlist   — brute-forces NEW param names into every position,
     because a parameter that never appeared in any crawled/archived
     request still needs testing

Positions covered: path, host_header, header, get, post_form, post_json,
graphql_var, multipart. extended-ssrf-search and Lorsrf each only cover a
subset of these; this is the union, plus GraphQL/multipart which neither
tool (nor any of the 8 reviewed) supports at all.
"""
from __future__ import annotations

import json
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ssrf_recon.matching.name_match import name_matches, walk_json_keys
from ssrf_recon.matching.value_shape import value_shape_matches
from ssrf_recon.output import Candidate, DiscoveredURL

ALL_POSITIONS = [
    "path", "host_header", "header", "get", "post_form", "post_json",
    "graphql_var", "multipart",
]

# Fallback only -- used when no header wordlist is supplied at all (e.g. a
# direct unit-test call to inject_wordlist/build_candidates with no
# header_wordlist argument). The real default list is 39 names, loaded from
# wordlists/header_names.txt via config.DEFAULT_HEADER_WORDLIST -- see
# cli.py's match_cmd. Kept small and hardcoded here (not deleted) so this
# module has zero required file I/O of its own.
HEADER_INJECTION_CANDIDATES = [
    "X-Forwarded-For", "X-Forwarded-Host", "X-Original-URL", "X-Rewrite-URL",
    "Referer", "X-Forwarded-Proto", "X-Forwarded-Server",
]

# Added 2026-12-14: the wordlist bruteforce for post_form/post_json/multipart
# only ever tried POST -- a page that accepts the same body shape via PUT or
# PATCH (a REST update endpoint, say) was never guessed with those verbs.
# DELETE deliberately excluded by request -- rarely carries a body-encoded
# fetch-URL field, not worth tripling volume again for it.
BODY_METHODS = ["POST", "PUT", "PATCH"]


def _new_id() -> str:
    return uuid.uuid4().hex[:12]


def match_existing_get_params(disc: DiscoveredURL) -> list[Candidate]:
    candidates = []
    query = urlsplit(disc.url).query
    for k, v in parse_qsl(query, keep_blank_values=True):
        reasons = [f"name:{m}" for m in name_matches(k)]
        reasons += [f"value:{r}" for r in value_shape_matches(v)]
        if reasons:
            candidates.append(Candidate(
                id=_new_id(), url=disc.url, method=disc.method, position="get",
                param_name=k, original_value=v, match_reasons=reasons,
            ))
    return candidates


def match_existing_post_json(disc: DiscoveredURL) -> list[Candidate]:
    candidates = []
    if not disc.body:
        return candidates
    if disc.content_type and "json" not in disc.content_type:
        return candidates
    try:
        parsed = json.loads(disc.body)
    except ValueError:
        return candidates

    for key_path, value in walk_json_keys(parsed):
        leaf_name = key_path.rsplit(".", 1)[-1].split("[")[0]
        reasons = [f"name:{m}" for m in name_matches(leaf_name)]
        if isinstance(value, str):
            reasons += [f"value:{r}" for r in value_shape_matches(value)]
        if reasons:
            candidates.append(Candidate(
                id=_new_id(), url=disc.url, method=disc.method, position="post_json",
                param_name=key_path,
                original_value=value if isinstance(value, (str, int, float, bool)) else None,
                match_reasons=reasons, body_template=disc.body,
            ))
    return candidates


def match_existing_post_form(disc: DiscoveredURL) -> list[Candidate]:
    candidates = []
    if not disc.body:
        return candidates
    if disc.content_type and "json" in disc.content_type:
        return candidates
    for pair in disc.body.split("&"):
        if "=" not in pair:
            continue
        k, _, v = pair.partition("=")
        reasons = [f"name:{m}" for m in name_matches(k)]
        reasons += [f"value:{r}" for r in value_shape_matches(v)]
        if reasons:
            candidates.append(Candidate(
                id=_new_id(), url=disc.url, method=disc.method, position="post_form",
                param_name=k, original_value=v, match_reasons=reasons, body_template=disc.body,
            ))
    return candidates


def inject_wordlist(
    disc: DiscoveredURL,
    wordlist: list[str],
    positions: list[str],
    header_wordlist: list[str] | None = None,
) -> list[Candidate]:
    candidates: list[Candidate] = []
    for name in wordlist:
        if "get" in positions:
            candidates.append(Candidate(
                id=_new_id(), url=disc.url, method="GET", position="get",
                param_name=name, original_value=None, match_reasons=["wordlist_bruteforce"],
            ))
        if "post_form" in positions:
            for method in BODY_METHODS:
                candidates.append(Candidate(
                    id=_new_id(), url=disc.url, method=method, position="post_form",
                    param_name=name, original_value=None, match_reasons=["wordlist_bruteforce"],
                    body_template=f"{name}={{{{PAYLOAD}}}}",
                ))
        if "post_json" in positions:
            for method in BODY_METHODS:
                candidates.append(Candidate(
                    id=_new_id(), url=disc.url, method=method, position="post_json",
                    param_name=name, original_value=None, match_reasons=["wordlist_bruteforce"],
                    body_template=json.dumps({name: "{{PAYLOAD}}"}),
                ))
        if "multipart" in positions:
            for method in BODY_METHODS:
                candidates.append(Candidate(
                    id=_new_id(), url=disc.url, method=method, position="multipart",
                    param_name=name, original_value=None, match_reasons=["wordlist_bruteforce"],
                    body_template=(
                        f'--SSRFRECONBOUNDARY\r\nContent-Disposition: form-data; name="{name}"'
                        f"\r\n\r\n{{{{PAYLOAD}}}}\r\n--SSRFRECONBOUNDARY--"
                    ),
                ))

    if "path" in positions:
        candidates.append(Candidate(
            id=_new_id(), url=disc.url.rstrip("/") + "/{{PAYLOAD}}", method=disc.method,
            position="path", param_name="__path__", original_value=None,
            match_reasons=["wordlist_bruteforce"],
        ))

    if "host_header" in positions:
        candidates.append(Candidate(
            id=_new_id(), url=disc.url, method=disc.method, position="host_header",
            param_name="Host", original_value=None, match_reasons=["wordlist_bruteforce"],
            headers={"Host": "{{PAYLOAD}}"},
        ))

    if "header" in positions:
        for h in (header_wordlist if header_wordlist is not None else HEADER_INJECTION_CANDIDATES):
            candidates.append(Candidate(
                id=_new_id(), url=disc.url, method=disc.method, position="header",
                param_name=h, original_value=None, match_reasons=["wordlist_bruteforce"],
                headers={h: "{{PAYLOAD}}"},
            ))

    return candidates


def match_graphql_variables(endpoint_url: str, schema: dict | None, wordlist: list[str]) -> list[Candidate]:
    """Mutate variables by name/type pulled from introspection when
    available; fall back to name-guessing only when introspection is
    disabled on the target."""
    candidates = []
    if not schema:
        for name in wordlist:
            candidates.append(Candidate(
                id=_new_id(), url=endpoint_url, method="POST", position="graphql_var",
                param_name=name, original_value=None,
                match_reasons=["wordlist_bruteforce_graphql_no_schema"],
                body_template=json.dumps({"query": "query { __typename }", "variables": {name: "{{PAYLOAD}}"}}),
            ))
        return candidates

    for t in schema.get("types", []) or []:
        for f in t.get("fields", []) or []:
            for arg in f.get("args", []) or []:
                arg_name = arg.get("name", "")
                reasons = [f"name:{m}" for m in name_matches(arg_name)]
                if reasons:
                    candidates.append(Candidate(
                        id=_new_id(), url=endpoint_url, method="POST", position="graphql_var",
                        param_name=f"{t.get('name')}.{f.get('name')}.{arg_name}",
                        original_value=None, match_reasons=reasons,
                        body_template=json.dumps({
                            "query": f'query {{ {f.get("name")}({arg_name}: "{{{{PAYLOAD}}}}") }}'
                        }),
                    ))
    return candidates


def build_candidates(
    disc: DiscoveredURL,
    wordlist: list[str],
    positions: list[str] | None = None,
    graphql_schema: dict | None = None,
    header_wordlist: list[str] | None = None,
) -> list[Candidate]:
    positions = positions or ALL_POSITIONS
    candidates: list[Candidate] = []

    candidates += match_existing_get_params(disc)
    candidates += match_existing_post_json(disc)
    candidates += match_existing_post_form(disc)

    bruteforce_positions = [p for p in positions if p != "graphql_var"]
    candidates += inject_wordlist(disc, wordlist, bruteforce_positions, header_wordlist)

    if "graphql_var" in positions and "graphql" in disc.url.lower():
        candidates += match_graphql_variables(disc.url, graphql_schema, wordlist)

    return candidates


def _set_nested(obj: dict, dotted_path: str, value) -> None:
    """Best-effort nested dict-key set for simple a.b.c paths. Array-index
    paths (a[0].b) are NOT mutated here — they fall through to the
    body_template's {{PAYLOAD}} string-replace, which only fires for
    wordlist-injected candidates (which always carry a real placeholder),
    not for existing-param matches inside an array (no placeholder exists
    there yet). Known v1 limitation: an array-nested existing-param match is
    still flagged by build_candidates(), but confirmation won't actually
    mutate it — tracked, not silently pretended to work."""
    if "[" in dotted_path:
        return
    parts = dotted_path.split(".")
    cur = obj
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            return
        cur = cur[p]
    if isinstance(cur, dict):
        cur[parts[-1]] = value


def build_request(candidate: Candidate, payload: str) -> dict:
    """Substitute `payload` into the right place for this candidate's
    position. Returns kwargs ready for httpx.Client.request(**kwargs)."""
    url = candidate.url
    headers = dict(candidate.headers)
    content: str | None = None

    if candidate.position == "path":
        url = url.replace("{{PAYLOAD}}", payload)

    elif candidate.position == "get":
        if candidate.original_value is not None:
            parts = urlsplit(url)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            pairs = [(k, payload if k == candidate.param_name else v) for k, v in pairs]
            url = urlunsplit(parts._replace(query=urlencode(pairs)))
        else:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{candidate.param_name}={payload}"

    elif candidate.position in ("post_form", "post_json", "multipart", "graphql_var"):
        content = (candidate.body_template or "").replace("{{PAYLOAD}}", payload)
        if candidate.position == "post_json" and candidate.original_value is not None:
            try:
                parsed = json.loads(candidate.body_template or "{}")
                _set_nested(parsed, candidate.param_name, payload)
                content = json.dumps(parsed)
            except ValueError:
                pass

    elif candidate.position in ("host_header", "header"):
        headers = {k: v.replace("{{PAYLOAD}}", payload) for k, v in headers.items()}

    return {"method": candidate.method, "url": url, "headers": headers, "content": content}


def build_chunked_request(candidates: list[Candidate], payloads: dict[str, str]) -> dict:
    """Like build_request, but sets MULTIPLE candidates' params at once in
    one request — all candidates must share (url, method, position); see
    confirm/chunking.py for the grouping that guarantees this. `payloads`
    maps candidate.id -> the value to inject for that one candidate (each
    gets its own distinguishable value, typically a shared OOB hostname
    with a per-candidate path)."""
    if not candidates:
        raise ValueError("build_chunked_request needs at least one candidate")

    first = candidates[0]
    url = first.url
    method = first.method
    position = first.position
    headers = dict(first.headers)
    content: str | None = None

    if position == "get":
        sep = "&" if "?" in url else "?"
        url = url + sep + "&".join(f"{c.param_name}={payloads[c.id]}" for c in candidates)

    elif position == "post_form":
        content = "&".join(f"{c.param_name}={payloads[c.id]}" for c in candidates)
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

    elif position == "post_json":
        content = json.dumps({c.param_name: payloads[c.id] for c in candidates})
        headers.setdefault("Content-Type", "application/json")

    elif position == "multipart":
        boundary = "SSRFRECONCHUNKBOUNDARY"
        parts = [
            f'--{boundary}\r\nContent-Disposition: form-data; name="{c.param_name}"'
            f"\r\n\r\n{payloads[c.id]}"
            for c in candidates
        ]
        content = "\r\n".join(parts) + f"\r\n--{boundary}--"
        headers.setdefault("Content-Type", f"multipart/form-data; boundary={boundary}")

    elif position == "header":
        for c in candidates:
            headers[c.param_name] = payloads[c.id]

    else:
        raise ValueError(f"position {position!r} is not chunkable")

    return {"method": method, "url": url, "headers": headers, "content": content}
