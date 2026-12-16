# marquee-tmdb-relay

Caching, rate-limited TMDB v3 metadata proxy relay for **Marquee**, designed to run at **\$0/mo** on an Oracle Cloud Free Tier VPS behind **Cloudflare Free CDN** (`tmdb.marqueemedia.org`).

## Features

- **Strict 14-endpoint TMDB v3 allowlist** matching Marquee's exact metadata API usage (read-only `GET`, strips client `api_key`, canonicalizes query parameters and `append_to_response`).
- **3-tier caching:**
  - **Tier 0:** Cloudflare Free Edge CDN via `Cache-Control: public, max-age=..., s-maxage=..., stale-while-revalidate=...`
  - **Tier 1:** Bounded in-memory LRU (`moka`) storing gzip-compressed JSON
  - **Tier 2:** Persistent SQLite (WAL mode) with automatic TTL + LRU size pruning
- **Singleflight coalescing:** Concurrent cache misses for the same key share 1 upstream TMDB request.
- **Stale-while-revalidate:** Serves stale cached responses immediately while refreshing in the background.
- **Global upstream rate limiter + dual per-IP buckets:** Protects your TMDB API token from bursts while keeping cache hits fast.
- **100% `rustls` (zero OpenSSL)** — single small binary, multi-arch Docker friendly (`amd64` / `arm64`).

## Quick Start (Oracle Free Tier + Cloudflare Tunnel)

1. Copy `.env.example` to `.env` and fill in `TMDB_API_TOKEN` (v4 Read Access Token) and `CLOUDFLARE_TUNNEL_TOKEN`:
   ```bash
   cp .env.example .env
   ```

2. Start the relay + Cloudflare Tunnel (zero public ports needed on Oracle VCN):
   ```bash
   docker compose --profile tunnel up -d --build
   ```

3. In **Cloudflare Zero Trust → Networks → Tunnels**, map public hostname:
   - **Subdomain:** `tmdb`
   - **Domain:** `marqueemedia.org`
   - **Service:** `http://tmdb-relay:8080`

4. **Important — Add 1 Free Cloudflare Cache Rule** (Cloudflare does not cache JSON API paths by default):
   - In Cloudflare Dashboard → **Caching → Cache Rules → Create rule**:
   - **Rule name:** `Cache TMDB Relay v3 API`
   - **When incoming requests match:** `URI Path` `starts with` `/3/`
   - **Cache eligibility:** `Eligible for cache`
   - **Edge TTL:** `Use cache-control header if present, bypass cache if not`

5. Verify edge + origin caching:
   ```bash
   curl -i "https://tmdb.marqueemedia.org/3/configuration"
   # Expect:
   #   X-Marquee-Cache: MISS (first call), then HIT-L1 or CF-Cache-Status: HIT
   #   Cache-Control: public, max-age=3600, s-maxage=86400, stale-while-revalidate=604800
   ```

## Local Development & Tests

```bash
cargo test
```

## Attribution

This product uses the TMDB API but is not endorsed or certified by TMDB.
