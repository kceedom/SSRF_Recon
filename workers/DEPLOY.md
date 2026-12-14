# Deploying the OOB responder

Nothing here is deployed automatically by this repo or by any script in it.
Run these yourself, from this `workers/` directory, when you're ready.

This creates a **new, separate Worker** (`ssrf-recon-oob`) — it does not
touch, overwrite, or reuse any existing worker already running on the
account.

1. Create a KV namespace for hit logging:
   ```
   wrangler kv:namespace create OOB_HITS
   ```
   Copy the returned `id` into `wrangler.toml`'s `kv_namespaces[0].id`.

2. Set the shared secret (must match `SSRF_RECON_OOB_SHARED_SECRET` in the
   client's `.env`):
   ```
   wrangler secret put OOB_SHARED_SECRET
   ```

3. (Optional) Set a fixed response token, otherwise the responder falls
   back to echoing the correlation ID itself as the token:
   ```
   wrangler secret put OOB_SECRET_TOKEN
   ```

4. Deploy:
   ```
   wrangler deploy
   ```

5. Point `SSRF_RECON_OOB_HOST` in the client's `.env` at the resulting
   `*.workers.dev` hostname (or a custom domain route, if you set one up).

## Known limitation

This Worker only sees HTTP(S) interactions. A target that resolves the
hostname via DNS but never completes an HTTP request (DNS-only blind SSRF)
is invisible to it — Burp Collaborator and interactsh detect that case by
running their own authoritative DNS server, which this Worker does not do.
`ssrf_recon.confirm.oob` does not claim to detect DNS-only interactions;
treat that as an open gap, not a bug to silently work around.
