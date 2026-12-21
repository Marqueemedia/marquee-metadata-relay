# marquee-metadata-relay (TMDB v3 + TVDB v4 Metadata Relay)

Caching, rate-limited **TMDB v3 (`/3/*`)** and **TheTVDB v4 (`/v4/*`)** metadata proxy relay for **Marquee**, designed to run at **\$0/mo** on an Oracle Cloud Free Tier VPS behind **Cloudflare Free CDN** (`metadata.getmarquee.org`).

## Features

- **Dual-provider strict allowlists:**
  - **TMDB v3 (`/3/*`):** 15 read-only `GET` route patterns (18 endpoints) matching Marquee's movie/TV/discover/people usage (strips client `api_key` and unused query params, canonicalizes BCP-47 `language` tags, query parameters, and `append_to_response`).
  - **TheTVDB v4 (`/v4/*`):** 6 read-only `GET` endpoints (`/languages`, `/series/{id}/extended`, `/series/{id}/episodes/{season_type}[/{lang}]`, `/search`, `/search/remoteid/{id}`, `/updates`) with server-side JWT `POST /login` management, proactive 24-day refresh, 401 auto-retry, all 8 official season types, 2–4 char language codes (including `zhtw`), and 15-minute `/updates?since=` bucketing with 90-day bounds. Never exposes `/v4/login` publicly.
- **3-tier caching (10k-user scale ready):**
  - **Tier 0:** Cloudflare Free Edge CDN + Smart Tiered Cache via `Cache-Control: public, max-age=..., s-maxage=..., stale-while-revalidate=..., stale-if-error=...`
  - **Tier 1:** Bounded in-memory LRU (`moka`) storing gzip-compressed JSON (search queries stay L1-only so one-off typos never churn disk)
  - **Tier 2:** Persistent SQLite (WAL mode) with batched `last_hit_at` writes, chunked `incremental_vacuum`, age/status-aware `7d` TTLs for catalog movies & ended TV series, and optional TVDB `/v4/updates`-driven proactive stale marking
- **Singleflight coalescing + overload protection:** Concurrent cache misses for the same key share 1 detached upstream request (cancellation-safe); bounded per-provider concurrency & wait timeouts shed excess misses with `503 Service Unavailable` + `Retry-After`.
- **Stale-while-revalidate & stale-if-error:** Serves stale cached responses immediately while refreshing in the background (with capped SWR concurrency), and falls back to expired SQLite `200 OK` entries (`STALE-IF-ERROR`) if TMDB/TVDB has an outage.
- **Zero-copy gzip & `ETag` (`304 Not Modified`):** Streams pre-compressed gzip bytes directly when `Accept-Encoding: gzip` is present and supports RFC 9110 weak `ETag` / `If-None-Match` revalidation.
- **Independent upstream rate limiters + IPv6 `/64` per-IP buckets:** Separate upstream pacing for TMDB (`35 RPS`) and TVDB (`15 RPS`), TVDB `/login` failure backoff cooldown, and IPv6 `/64` subnet normalization.
- **Observability:** JSON metrics at `/metrics` and Prometheus text exposition at `/metrics?format=prometheus` (or `Accept: text/plain`), plus SQLite-checked `/healthz`.
- **100% `rustls` (zero OpenSSL)** — single small binary, multi-arch Docker friendly (`amd64` / `arm64`).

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

5. Verify edge + origin caching:
   ```bash
   curl -i "https://metadata.getmarquee.org/3/configuration"
   curl -i "https://metadata.getmarquee.org/v4/languages"
   # Expect:
   #   X-Marquee-Cache: MISS (first call), then HIT-L1 or CF-Cache-Status: HIT
   #   Cache-Control: public, max-age=3600, s-maxage=86400, stale-while-revalidate=604800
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
