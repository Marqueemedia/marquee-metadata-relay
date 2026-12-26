# marquee-metadata-relay (TMDB v3 + TVDB v4 Metadata Relay)

Caching, rate-limited **TMDB v3 (`/3/*`)** and **TheTVDB v4 (`/v4/*`)** metadata proxy relay for **Marquee**, designed to run at **\$0/mo** on an Oracle Cloud Free Tier VPS behind **Cloudflare Free CDN** (`metadata.getmarquee.org`).

## Features

- **Dual-provider strict allowlists:**
  - **TMDB v3 (`/3/*`):** Read-only `GET` allowlist matching Marquee's movie/TV/charts/lists/discover/people/search usage (strips client `api_key` and unused query params, canonicalizes BCP-47 `language` tags, query parameters, and `append_to_response`).
  - **TheTVDB v4 (`/v4/*`):** 6 read-only `GET` endpoints (`/languages`, `/series/{id}/extended`, `/series/{id}/episodes/{season_type}[/{lang}]`, `/search`, `/search/remoteid/{id}`, `/updates`) with server-side JWT `POST /login` management, proactive 24-day refresh, 401 auto-retry, all 8 official season types, 2–4 char language codes (including `zhtw`), and 15-minute `/updates?since=` bucketing with 90-day bounds. Never exposes `/v4/login` publicly.
- **Privacy-preserving OAuth Broker (`/oauth/*`):** Unified 1-click OAuth handoff for **Trakt**, **TMDB v4**, **Simkl**, **AniList**, **MyAnimeList**, and **MDBList** with zero long-term user token storage. Stateless for Trakt/TMDB/Simkl/MDBList; short-TTL (5 min pending / 60 s completed) atomic one-time in-memory poll handoff with constant-time `poll_secret` verification for AniList & MyAnimeList, strict `Cache-Control: no-store`, static CSP-hardened HTML callbacks, 4 KiB request cap, and per-IP rate limiting. Discovery via `GET /oauth/providers`.
- **3-tier caching (10k–100k-user scale ready):**
  - **Tier 0:** Cloudflare Free Edge CDN + Smart Tiered Cache via `Cache-Control: public, max-age=..., s-maxage=..., stale-while-revalidate=..., stale-if-error=...` (with `s-maxage` capped to remaining origin freshness)
  - **Tier 1:** Bounded in-memory LRU (`moka`) storing gzip-compressed JSON (`search`, `discover/movie`, and `/v4/updates` stay L1-only so high-cardinality/short-lived queries never churn disk)
  - **Tier 2:** Persistent SQLite (WAL mode, dedicated single-writer + multi-reader pools, rowid table for compact indexes) with chunked `last_hit_at` flushes, batched expired deletes, freelist-driven `incremental_vacuum`, age/status-aware `7d` TTLs for catalog movies & ended TV series, and optional TVDB `/v4/updates` + TMDB `/3/*/changes` proactive invalidators
- **Singleflight coalescing, circuit breakers & overload protection:** Concurrent cache misses for the same key share 1 tracked detached upstream request; per-provider circuit breakers and shared jittered `429` cooldowns short-circuit outages directly into `STALE-IF-ERROR`; SWR refreshes reserve 50% of upstream permits for live traffic; excess misses shed with `503 Service Unavailable` + jittered `Retry-After`.
- **Stale-while-revalidate & stale-if-error:** Serves stale cached responses immediately while refreshing in the background (with capped SWR concurrency), and falls back to expired SQLite `200 OK` entries (`STALE-IF-ERROR`) if TMDB/TVDB has an outage.
- **Zero-copy gzip & stable content-hash `ETag` (`304 Not Modified`):** Streams pre-compressed gzip bytes directly when `Accept-Encoding: gzip` (or `*`) is present, offloads large compress/decompress/JSON parsing onto `spawn_blocking`, and emits SHA-256 content-derived weak `ETag`s so unchanged metadata returns `304 Not Modified` across origin refreshes and Cloudflare edge revalidations.
- **Independent upstream rate limiters, daily quota budgets & IPv6 `/64` per-IP buckets:** Separate upstream pacing for TMDB (`35 RPS`) and TVDB (`15 RPS`), hard rolling UTC daily upstream caps (`TMDB_DAILY_QUOTA` / `TVDB_DAILY_QUOTA`, falling back to `STALE-IF-ERROR` / `503`), TVDB `/login` failure backoff cooldown, tiered per-IP limits (hit, miss, and `6 RPS` search/discover miss-only), IPv6 `/64` subnet normalization, 60s DashMap eviction + `shrink_to_fit()`, and origin-level `403` enforcement against browser `Origin`/`Referer` hotlinking and missing `Marquee/` User-Agents.
- **Observability:** JSON metrics at `/metrics` and full-parity Prometheus exposition (including latency histograms & saturation gauges) at `/metrics?format=prometheus` (or `Accept: text/plain`), cached L2 stats, `cf-ray`-correlated query-redacted tracing, and SQLite-checked `/healthz` + built-in `--healthcheck` flag (zero `curl` in container).
- **100% `rustls` (zero OpenSSL)** — single small binary, multi-arch Docker friendly (`amd64` / `arm64`), and active-active HA friendly by attaching 2 VPS nodes to the same Cloudflare Tunnel.

## Quick Start (Oracle Free Tier + Cloudflare Tunnel)

1. Copy `.env.example` to `.env` and fill in `TMDB_API_TOKEN`, `TVDB_API_KEY` (and optional `TVDB_PIN`), `CLOUDFLARE_TUNNEL_TOKEN`, and (recommended for public tunnels) `METRICS_TOKEN` to protect `/metrics`:
   ```bash
   cp .env.example .env
   ```

2. Start the relay + Cloudflare Tunnel (zero public ports needed on Oracle VCN):
   ```bash
   docker compose --profile tunnel up -d --build
   ```

3. In **Cloudflare Zero Trust → Networks → Tunnels**, map public hostname:
   - **Subdomain:** `metadata`
   - **Domain:** `getmarquee.org`
   - **Service:** `http://metadata-relay:8080`

4. **Important — Add 1 Free Cloudflare Cache Rule** (Cloudflare does not cache JSON API paths by default):
   - In Cloudflare Dashboard → **Caching → Cache Rules → Create rule**:
   - **Rule name:** `Cache Marquee Metadata Relay`
   - **When incoming requests match:** `URI Path` `starts with` `/3/` **OR** `URI Path` `starts with` `/v4/`
   - **Cache eligibility:** `Eligible for cache`
   - **Edge TTL:** `Use cache-control header if present, bypass cache if not`

5. **Recommended — Add Cloudflare Free WAF & Rate Limit Rules** (stops junk before it hits the Cloudflare Tunnel; the Rust origin also enforces these as defense-in-depth):
   - **WAF Custom Rule 1 (Block non-GET/HEAD & browser hotlinking):**
     `(starts_with(http.request.uri.path, "/3/") or starts_with(http.request.uri.path, "/v4/")) and (not http.request.method in {"GET" "HEAD"} or http.request.headers["origin"][0] ne "" or http.request.headers["referer"][0] ne "" or not starts_with(http.user_agent, "Marquee/"))` → **Block**
   - **Rate Limiting Rule (Free tier allows 1 rule — target search/discover):**
     `http.request.uri.path starts with "/3/search/" or http.request.uri.path in {"/3/discover/movie" "/3/discover/tv"} or http.request.uri.path eq "/v4/search"` → **80 requests / 10 seconds per IP** → **Block**

6. Verify edge + origin caching:
   ```bash
   curl -i -A "Marquee/2.0.0" "https://metadata.getmarquee.org/3/configuration"
   curl -i -A "Marquee/2.0.0" "https://metadata.getmarquee.org/v4/languages"
   # Expect:
   #   X-Marquee-Cache: MISS (first call), then HIT-L1 or CF-Cache-Status: HIT
   #   Cache-Control: public, max-age=3600, s-maxage=86400, stale-while-revalidate=604800, stale-if-error=604800
   ```

## Web UI (Status Page & Admin Dashboard)

- **Public Status Page (`GET /`):** Content-negotiated — returns a self-contained, zero-JavaScript HTML status page (inline CSS, automatic light/dark mode, live SQLite/TMDB/TVDB/OAuth capability badges) when a browser sends `Accept: text/html` (or `?format=html`), while continuing to return the exact existing JSON payload for `curl`, API clients, and `?format=json`.
- **Local Admin & Metrics Dashboard (`GET /dashboard`):** Embedded vanilla HTML/CSS/JS dashboard (zero Node/npm build step, zero external CDN dependencies, strict CSP with `require-trusted-types-for 'script'`, light/dark mode toggle). Displays live KPIs, SVG time-series charts, TMDB/TVDB circuit & daily quota meters, L1/L2 cache health, sortable per-route breakdown, OAuth broker status, and an interactive endpoint/allowlist inspector. Protected by `METRICS_TOKEN` (`sessionStorage` + `Authorization: Bearer`) and kept **local-only** (blocked publicly by Cloudflare WAF Rule 1).
- **Allowlist & Cache Probe (`GET /dashboard/api/probe?path=...&live=false`):** Dry-run canonicalization & read-only cache peek by default (optional `live=true` fetches through the normal singleflight/circuit/quota pipeline). Protected by `Sec-Fetch-Site` anti-CSRF checks, per-IP rate limiting, and `METRICS_TOKEN`.

## Grafana & Prometheus Monitoring

Ready-to-import monitoring assets are included under [`monitoring/`](monitoring/):

- **Grafana dashboard:** Import [monitoring/grafana-dashboard.json](monitoring/grafana-dashboard.json) into Grafana (select your Prometheus datasource on import). Covers Overview KPIs (Hit Ratio, RPS, 304 %, Process RSS, Circuit Status), Inbound HTTP Status & Latency (p50/p95 by Hit/Stale/Miss), Egress vs. Upstream Bandwidth & Gzip/304 mix, Upstream Quota Utilization & Error Taxonomy, Top-10 Route-Family Miss Rates, L1/L2 Cache Utilization & LRU Evictions, and Background Worker/Invalidator Health.
- **Prometheus alerts:** Include [monitoring/alerts.yml](monitoring/alerts.yml) in your Prometheus `rule_files`.
- **Sample Prometheus scrape config:**
  ```yaml
  scrape_configs:
    - job_name: marquee-metadata-relay
      scrape_interval: 15s
      metrics_path: /metrics
      params:
        format: ["prometheus"]
      authorization:
        credentials: "${METRICS_TOKEN}"
      static_configs:
        - targets: ["127.0.0.1:8080"]
  ```

## Client Integration

See [MARQUEE_CLIENT_GUIDE.md](MARQUEE_CLIENT_GUIDE.md) for client-side URL canonicalization, `ETag`/`304` usage, rate-limit pacing, and allowlisted endpoint tables.

## Local Development & Tests

```bash
cargo test
# Optional live TVDB v4 smoke test:
TVDB_API_KEY=... cargo test -- --ignored live_tvdb_relay_smoke
```

## Attributions

- This product uses the TMDB API but is not endorsed or certified by TMDB.
- TV series metadata and artwork provided by [TheTVDB](https://thetvdb.com/).
