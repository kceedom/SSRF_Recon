/**
 * SSRF_Recon OOB responder — Cloudflare Worker.
 *
 * This is a brand-new, dedicated Worker. It does NOT reuse or modify any
 * existing worker on the account — deploy it under its own name (see
 * DEPLOY.md) so nothing else that already depends on a shared OOB endpoint
 * is affected.
 *
 * Routes:
 *   ANY  /c/<correlation_id>[.ext]
 *        Logs the hit (method, headers, body, client IP, timestamp) to KV,
 *        then returns a body shaped to match <ext> — json/xml/html/csv/txt
 *        carry a visible secret token, png/jpg/gif don't (same split as
 *        SSRF-Sheriff's content-specific responses). No <ext> defaults to
 *        plain text.
 *
 *   GET  /api/hits?since=<key>&secret=<shared_secret>
 *        Returns hits newer than <since> as JSON, polled by
 *        ssrf_recon.confirm.oob.poll_hits().
 *
 * Deploy requirements (see DEPLOY.md): a KV namespace bound as OOB_HITS, and
 * a Worker secret OOB_SHARED_SECRET matching SSRF_RECON_OOB_SHARED_SECRET
 * in the client's .env.
 *
 * KNOWN LIMITATION: this only sees HTTP(S) interactions. A target that
 * resolves the hostname via DNS but never sends an HTTP request (DNS-only
 * blind SSRF, which Collaborator/interactsh detect via their own
 * authoritative DNS server) is invisible here — that needs a real DNS
 * server component, out of scope for this Worker. Do not report a DNS-only
 * interaction type from this responder; it cannot produce one.
 */

const CONTENT_FOR_EXT = {
  json: { type: "application/json", body: (token) => JSON.stringify({ token }) },
  xml: { type: "application/xml", body: (token) => `<response><token>${token}</token></response>` },
  html: { type: "text/html", body: (token) => `<html><body>${token}</body></html>` },
  csv: { type: "text/csv", body: (token) => `token\n${token}\n` },
  txt: { type: "text/plain", body: (token) => token },
  png: { type: "image/png", body: () => PNG_1x1 },
  jpg: { type: "image/jpeg", body: () => PNG_1x1 },
  gif: { type: "image/gif", body: () => PNG_1x1 },
};

// 1x1 transparent PNG, raw bytes — reused as a stand-in for jpg/gif too,
// since what matters for the image canary check is the content-type header
// the target's sink receives, not real per-format image data.
const PNG_1x1 = Uint8Array.from(
  atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="),
  (c) => c.charCodeAt(0)
);

function parseCorrelation(pathname) {
  const m = pathname.match(/^\/c\/([a-f0-9]{8,64})(?:\.([a-z0-9]+))?$/);
  if (!m) return null;
  return { correlationId: m[1], ext: m[2] || null };
}

async function logHit(env, correlationId, request) {
  const key = `${Date.now()}-${correlationId}`;
  const record = {
    correlation_id: correlationId,
    timestamp: new Date().toISOString(),
    client_ip: request.headers.get("cf-connecting-ip") || "",
    method: request.method,
    url: request.url,
    headers: Object.fromEntries(request.headers.entries()),
    body:
      request.method !== "GET" && request.method !== "HEAD"
        ? await request.clone().text()
        : null,
    type: "http",
  };
  await env.OOB_HITS.put(key, JSON.stringify(record));
}

async function handleHits(request, env) {
  const url = new URL(request.url);
  if (url.searchParams.get("secret") !== env.OOB_SHARED_SECRET) {
    return new Response("forbidden", { status: 403 });
  }
  const since = url.searchParams.get("since");
  const list = await env.OOB_HITS.list();
  const hits = [];
  for (const k of list.keys) {
    if (since && k.name <= since) continue;
    const value = await env.OOB_HITS.get(k.name);
    if (value) hits.push(JSON.parse(value));
  }
  return new Response(JSON.stringify({ hits }), {
    headers: { "content-type": "application/json" },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/hits") {
      return handleHits(request, env);
    }

    const parsed = parseCorrelation(url.pathname);
    if (!parsed) {
      return new Response("not found", { status: 404 });
    }

    await logHit(env, parsed.correlationId, request);

    const content = CONTENT_FOR_EXT[parsed.ext] || CONTENT_FOR_EXT.txt;
    return new Response(content.body(env.OOB_SECRET_TOKEN || parsed.correlationId), {
      headers: { "content-type": content.type },
    });
  },
};
