# SSRF_Recon

A framework-agnostic SSRF discovery tool: SPA-aware crawling, nested/encoded
parameter matching across multiple injection positions, and correlated OOB
confirmation.

Built after comparing 8 existing public SSRF-discovery/exploitation tools
(SSRFmap, SSRFire, See-SURF, extended-ssrf-search, Lorsrf, SSRF-Sheriff,
assetnote/surf, PayloadsAllTheThings' tool list) — each covers part of the
pipeline well but assumes a specific shape of target (classic server-rendered
HTML, REST-only query params, a single injection position). This combines
the best mechanism from each stage rather than inheriting any one tool's
narrow assumptions, and adds coverage (SPA/headless crawling, GraphQL
variables, multipart, nested JSON, encoded values) that none of the eight
had at all.

## Pipeline

```
discover  →  match  →  confirm
```

- **discover** — SPA-aware: static HTML, JS-bundle regex scan, source-map
  harvesting, embedded framework state (`__NEXT_DATA__` etc.), a headless
  Playwright crawl for requests only ever built by a click handler, and
  WebSocket URL discovery. Also accepts a Burp sitemap export or a flat URL
  list (gau/waybackurls/manual).
- **match** — name-based + value-shape heuristics against existing
  parameters (recursing into nested JSON, decoding base64/URL-encoding
  first), plus curated-wordlist brute-force injection of new parameter
  names across 8 injection positions: path, Host header, other headers,
  GET, POST-form, POST-JSON, GraphQL variables, multipart. The three
  body-carrying positions (post_form/post_json/multipart) are each
  additionally guessed with PUT and PATCH as well as POST (added
  2026-12-14 — a REST update endpoint accepting the same body shape only
  via PUT/PATCH was never guessed before this; DELETE deliberately
  excluded, rarely carries a body-encoded fetch-URL field). A real
  existing request discovered via crawling (not the wordlist guess) is
  always tested with its true method, whatever that is — this only
  affects the three guessed verbs for new parameter names. The "other
  headers" position's own wordlist (header NAMES, not values) is separately
  loadable via `--header-wordlist` — defaults to the bundled 39-name
  `wordlists/header_names.txt` (replacing a 7-name hardcoded list, added
  2026-12-15 after a bookmarked Burp Intruder technique showed that gap:
  @0x0SojalSec's Pitchfork header-name-bruteforce + Collaborator-numeric-
  prefix-disambiguation trick). For an exhaustive sweep, point it at a much
  larger file instead — e.g. SecLists'
  `Miscellaneous/Web/http-request-headers/http-request-headers-fields-large.txt`
  (1172 names) or `Discovery/Web-Content/BurpSuite-ParamMiner/lowercase-headers`
  (1102 names, the same list Burp's own Param Miner extension uses) — neither
  is bundled here since most entries are generic HTTP headers with no
  SSRF/proxy/redirect relevance. Whatever size wordlist is used, each header
  name still gets correlated per-candidate through the same OOB chunking as
  every other wordlist-bruteforce position (`confirm/chunking.py`) — unlike
  the bookmarked Burp technique, which needs a manually-paired numeric
  Collaborator-subdomain prefix to tell candidates apart, this tool's chunking
  already assigns each candidate its own distinguishable path, so a large
  header wordlist doesn't need that extra manual disambiguation step.
- **confirm** — non-blind canary (text echo / redirect-follow /
  image-render-success) and correlated blind OOB, now with a predefined
  **payload library** (`confirm/payloads.py`) instead of one fixed value —
  the gap found 2026-12-14 re-auditing the 8 originally-reviewed tools from
  raw source instead of READMEs: this tool had full position coverage
  (8 positions, more than any of the 8) but only ever injected ONE value
  shape per candidate. Now:
  - **value-form battery** — real name/value-shape matches and one-off
    path/host_header candidates get 6 variant forms of the same OOB
    hostname (bare, http/https scheme, explicit port, trailing dot,
    userinfo prefix) against ONE shared instance, disambiguated by path.
  - **chunking** — wordlist-bruteforce get/post_form/post_json/multipart/
    header candidates (the large-volume set — 15k+ on a real target) are
    batched `--chunk-size` at a time into one request per chunk instead of
    one request per candidate (`confirm/chunking.py`), each keeping a
    distinguishable path so a single poll attributes a hit to the exact
    candidate — no shared-callback ambiguity, unlike the extended-ssrf-
    search technique this improves on.
  - **internal_probe** (opt-in) — static loopback/cloud-metadata battery
    (`confirm/internal_probe.py`), explicitly lower-confidence since these
    values aren't OOB-correlated; reported as `internal_probe_candidate`,
    never as a confirmed finding. GCP and Azure's metadata entries get
    their own correctly-pathed URLs (`/computeMetadata/v1/`,
    `/metadata/instance`, not AWS's `/latest/meta-data/` reused across all
    three as before 2026-12-14) and are paired with the header each
    provider's real metadata service requires (`Metadata-Flavor: Google`,
    `Metadata: true`) — sent on OUR probe request only, to catch the narrow
    case where the target forwards some of our headers onto its own
    outbound fetch. This does NOT bypass GCP/Azure's actual requirement or
    AWS IMDSv2's two-step token handshake, neither achievable via a single
    injected URL — see `hunt-ssrf/SKILL.md` for why no "detect the cloud,
    pick the right payload" scheme (the approach See-SURF's AI-fingerprint
    mode advertises) fixes that; the bottleneck is structural, not a
    guessing problem.

  Two independent OOB backends for the httpworkbench/oob modes above:
  - `httpworkbench` (recommended, default) — via
    [HTTP Workbench](https://httpworkbench.com)'s REST API. One instance
    per candidate, each with its own hostname and its own HTTP+DNS+SMTP log
    stream — correlation is by construction, no shared-callback bisection,
    and it detects DNS-only blind SSRF, which the Worker below cannot.
    Needs no domain of our own.
  - `oob` (fallback) — our own Cloudflare Worker (see `workers/`). HTTP-only,
    requires deploying `workers/oob_responder.js` yourself
    (`workers/DEPLOY.md`) — nothing auto-deploys.

## Install

```
pip install -e .
playwright install chromium   # only needed for --crawl's headless step
cp .env.example .env          # fill in OOB host/secret if using OOB confirmation
```

## Usage

```
ssrf-recon discover --crawl https://target.example/ -o urls.jsonl
ssrf-recon match --in urls.jsonl -o candidates.jsonl
ssrf-recon confirm --in candidates.jsonl --mode canary,oob -o confirmed.jsonl

# or all three in one go
ssrf-recon run --crawl https://target.example/ -o confirmed.jsonl
```

## OOB confirmation setup

Default (`httpworkbench`): create a scoped API key (`instances:read`,
`instances:write`, `logs:read` — no `instances:delete` or `logs:stream`
needed) under Settings → API Keys at <https://httpworkbench.com>, put it in
`.env` as `HTTPWORKBENCH_API_KEY`. Nothing else to deploy.

Fallback (`oob`): needs the Cloudflare Worker in `workers/` deployed first —
see `workers/DEPLOY.md`. Not deployed automatically by this repo.

## Content-type matching for OOB responses (teknogeek/ssrf-sheriff's technique)

`confirm/content_type_guess.py` guesses a response shape (JSON/XML/HTML/CSV,
falling back to plain text) from a candidate's param name and URL, so a
render/preview sink expecting e.g. JSON back doesn't silently discard a
plain-text OOB hit. Added 2026-12-14. Image types (PNG/JPEG) are NOT
implemented and are not a planned addition: verified live against
httpworkbench's real API that its `raw` response field cannot carry binary
bytes at all -- every byte above 127 (which real image formats are full of)
gets silently re-encoded in transit and comes back corrupted. Confirmed
with a real test instance: sent `89504e470d0a1a0aff007f80`, received
`c289504e470d0a1a0ac3bf007fc280`. httpworkbench's own docs offer no
base64/binary alternative to this field. This is a structural limit of
that backend, not an unfinished feature.

## Known limitations (stated, not hidden)

- Array-indexed JSON parameter paths (`items[2].url`) are flagged by
  matching but not yet mutated by confirmation — tracked in
  `matching/positions.py`.
- `match`'s SSRF_PARAM_KEYWORDS list includes some keywords (e.g.
  `address`) broad enough to also match pure object-ID parameters
  (`addressId`) that aren't URL-fetch candidates at all — a real false
  positive found running against a live target's recon inventory
  2026-12-14, not yet narrowed.
- `confirm/canary.py`'s image check now requires a baseline/control
  response and only fires if the canary response differs from it — fixed
  2026-12-14 after it false-positived on every hit of a static
  tracking-pixel beacon endpoint (which always returns `image/gif`
  regardless of input). It still can't catch a sink that embeds the
  result differently (e.g. a base64 data URI in a JSON wrapper), and the
  baseline comparison itself can still be fooled by a sink whose non-image
  output happens to vary by chance between requests (timestamps, nonces)
  — not yet hardened against that case.
- `confirm/canary.py`'s redirect check now only inspects real 3xx hops
  (`response.history`) — the earlier version also checked the final
  response/request URL even with no redirect, which is always true for a
  get/path-position injection and so always false-positived. Fixed
  2026-12-14, same live-target run as the image-check bug above.
- httpworkbench's Beta plan has a hard 300-instance cap (account-wide,
  not per-run). A real target's chunkable-candidate set can easily exceed
  this: the floor is the number of distinct (url, method, position)
  groups (one instance minimum per group, however high --chunk-size is
  set) plus however many "individual" (real-match + path/host_header)
  candidates get the 6-form battery — 284 + 74 = 358 on a live run against
  a real target 2026-12-14, over the cap regardless of chunk size. No
  workaround implemented yet (splitting the run across multiple
  clear-instances passes, or switching that run to the oob/Worker backend
  which has no instance concept, both viable but not automated). The 429
  backoff above is unrelated and does not help here — this is a 403 hard
  quota, not a rate limit.

## License

MIT
