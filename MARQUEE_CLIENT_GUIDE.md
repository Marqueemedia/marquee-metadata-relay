# Marquee App Integration Guide — `marquee-metadata-relay`

This guide documents how the **Marquee** application should call the metadata relay (`https://metadata.getmarquee.org`, or a self-hosted instance) to maximize **Cloudflare Tier-0 edge cache hits**, minimize bandwidth and latency, and stay safely within rate limits.

---

## 1. Architecture & Why Client-Side Canonicalization Matters

Requests flow through three cache tiers:

1. **Tier 0 — Cloudflare Edge CDN:** Caches `/3/*` and `/v4/*` based on `Cache-Control: public, s-maxage=...`.
2. **Tier 1 — Origin RAM (`moka`):** Bounded in-memory LRU storing pre-compressed gzip JSON.
3. **Tier 2 — Origin Disk (`SQLite` WAL):** Persistent cache with stale-while-revalidate (`STALE`) and outage fallback (`STALE-IF-ERROR`).

> **Important:** The relay canonicalizes query strings at the origin, **but Cloudflare Tier-0 keys on the exact raw URL sent by the client**. Following the canonicalization rules below lets Cloudflare serve responses directly from the edge without hitting the origin VPS.

---

## 2. Client-Side URL Canonicalization Rules

Apply these rules whenever Marquee builds a relay URL:

1. **Never send provider secrets or keys in query strings**
   - Do **not** append `api_key=...` (TMDB) or `apikey=...` / `token=...` (TVDB) to relay requests.
   - The relay injects its own upstream credentials; passing user keys in the URL busts Cloudflare's Tier-0 edge cache.
2. **Sort query parameters alphabetically** and **sort `append_to_response` tokens alphabetically**
   - Good: `/3/movie/438631?append_to_response=alternative_titles,credits,external_ids,release_dates&language=en-US`
   - Bad: `/3/movie/438631?language=en-us&append_to_response=release_dates,credits,external_ids&api_key=abc`
3. **Omit default values**
   - **TMDB:** Omit `page=1` and `include_adult=false`.
   - **TVDB `/series/{id}/extended`:** Omit `short=false`.
   - **TVDB `/episodes/*` and `/updates`:** Always include `page=0` (TVDB v4 OpenAPI uses 0-indexed `page`).
4. **Normalize casing and whitespace**
   - **`language` (TMDB):** BCP-47 casing (`en-US`, `pt-BR`, `zh-Hant-TW`, `fr`).
   - **`region` (TMDB):** Uppercase ISO 3166-1 alpha-2 (`US`, `GB`, `CA`).
   - **`query` (TMDB & TVDB search):** Trim leading/trailing spaces, collapse internal whitespace to single spaces, and lowercase (`breaking bad`).
   - **`lang` / `primaryLanguage` (TVDB):** Lowercase 2–4 character TVDB language code (`eng`, `pt`, `zhtw`).
5. **Do not send parameters ignored by the upstream API**
   - Do not send `region` or `include_adult` to `/3/trending/{all|tv}/week`.
   - Do not send `include_adult` to `/3/movie/upcoming`.
6. **Bucket time-based queries client-side**
   - **TVDB `/v4/updates?since=`:** Floor Unix timestamps to **15-minute buckets** before calling the relay:
     ```ts
     const bucketedSince = Math.floor(unixSeconds / 900) * 900;
     ```
     Without client-side bucketing, every Marquee instance sends a different timestamp and misses Cloudflare Tier-0.
   - **TMDB `/3/discover/movie`:** Align `release_date.gte` / `release_date.lte` (`YYYY-MM-DD`) to UTC day boundaries rather than local timezone offsets so users worldwide share one edge-cached response.

---

## 3. Compression & Conditional Requests (`ETag` / `304`)

- **Always send `Accept-Encoding: gzip`:** The relay stores gzip-compressed JSON in L1/L2 and streams those bytes directly (zero-copy) when `Accept-Encoding: gzip` is present.
- **Use `ETag` + `If-None-Match` on metadata refreshes:**
  - Every `200 OK` response includes a stable content-hashed weak `ETag` (e.g., `ETag: W/"a1b2c3d4e5f60718-4821"`). Because it is derived from the payload content rather than fetch time, unchanged metadata keeps the same `ETag` even after origin TTL refreshes.
  - Store the `ETag` alongside cached records in Marquee's local database and send `If-None-Match: <etag>` when revalidating.
  - When unchanged, the relay responds with **`304 Not Modified`** and an empty body—saving bandwidth for both Marquee and the relay.
- **Honor `Cache-Control: max-age` locally:** Avoid re-requesting `/3/configuration` or `/v4/languages` on every app launch.

---

## 4. TheTVDB v4 Relay-Specific Behavior

- **Do not call `POST /v4/login`:** The relay handles TVDB v4 JWT login, proactive 24-day refresh, and automatic `401` retry internally. Public `/v4/login` is intentionally blocked (`404`).
- **Omit `Authorization` header in public relay mode:** Only send `Authorization: Bearer <token>` if the user configured a private self-hosted relay with `RELAY_AUTH_TOKEN`.
- **Polling `/v4/updates`:**
  - `since` must be within the last **90 days** (older or far-future timestamps return `400 Bad Request`).
  - On TVDB v4, `type=series` only includes series-level record changes—**not** individual episode edits. If Marquee needs episode or season changes, poll `type=episodes` and/or `type=seasons` as well.
  - Allowed `action` values: `create`, `update`, `delete`.
- **Supported TVDB season types:** `default`, `official`, `dvd`, `absolute`, `alternate`, `regional`, `altdvd`, `alttwo`.
- **Supported TVDB language codes:** 2–4 ASCII letters (e.g., `eng`, `jpn`, `pt`, `zhtw`).

---

## 5. Allowlisted Endpoints Quick Reference

Only read-only `GET` requests matching the routes below are allowed (all others return `404`).

### TMDB v3 (`/3/*`)
| Endpoint | Allowed Query Parameters | Origin Fresh / Edge TTL |
|---|---|---|
| `/3/configuration` | *(none)* | 24h / 24h |
| `/3/movie/{id}` | `append_to_response` (`alternative_titles`, `credits`, `external_ids`, `release_dates`), `language` | 24h / 6h *(7d / 24h if released >1y ago)* |
| `/3/movie/{id}/recommendations` | `language`, `page` (`1..100`) | 24h / 6h |
| `/3/movie/{popular\|upcoming\|top_rated\|now_playing}` | `language`, `region`, `page` (`1..100`) | 2h / 1h |
| `/3/tv/{popular\|top_rated\|on_the_air\|airing_today}` | `language`, `page` (`1..100`) | 2h / 1h |
| `/3/list/{id}` | `language`, `page` (`1..100`) | 2h / 1h |
| `/3/tv/{id}` | `append_to_response` (`aggregate_credits`, `alternative_titles`, `content_ratings`, `credits`, `external_ids`), `language` | 12h / 4h *(7d / 24h if Ended/Canceled)* |
| `/3/tv/{id}/season/{season}` | `language` | 12h / 4h |
| `/3/tv/{id}/episode_groups` | `language` | 24h / 6h |
| `/3/tv/episode_group/{group_id}` | `language` | 24h / 6h |
| `/3/tv/{id}/recommendations` | `language`, `page` (`1..100`) | 24h / 6h |
| `/3/collection/{id}` | `language` | 24h / 6h |
| `/3/find/{external_id}` | `external_source` (**required**: `imdb_id`, `tvdb_id`), `language` | 24h / 6h |
| `/3/person/{id}` | `append_to_response` (`combined_credits`, `external_ids`), `language` | 24h / 6h |
| `/3/search/movie` | `query` (**required**), `language`, `include_adult`, `region`, `primary_release_year`, `page` | 2h / 1h |
| `/3/search/tv` | `query` (**required**), `language`, `include_adult`, `first_air_date_year`, `page` | 2h / 1h |
| `/3/search/multi`, `/3/search/person` | `query` (**required**), `language`, `include_adult`, `page` | 2h / 1h |
| `/3/trending/{all\|tv}/week` | `language`, `page` (`1..100`) | 2h / 1h |
| `/3/discover/movie` | `language`, `region`, `include_adult`, `page`, `with_release_type`, `release_date.gte`, `release_date.lte`, `sort_by`, `vote_count.gte`, `with_companies`, `with_keywords` | 2h / 1h |
| `/3/discover/tv` | `language`, `include_adult`, `page`, `sort_by`, `vote_count.gte`, `with_companies`, `with_keywords` | 2h / 1h |

> **Note:** `append_to_response` tokens are strictly scoped per resource type. Sending a TV-only token (e.g., `content_ratings`) to `/3/movie/{id}` returns `400 Bad Request`.

### TheTVDB v4 (`/v4/*`)
| Endpoint | Allowed Query Parameters | Origin Fresh / Edge TTL |
|---|---|---|
| `/v4/languages` | *(none)* | 24h / 24h |
| `/v4/series/{id}/extended` | `meta` (`translations`, `episodes`), `short` (`true`/`false`) | 12h / 4h *(7d / 24h if Ended)* |
| `/v4/series/{id}/episodes/{season_type}` | `page` (`0..49`, default `0`), `season` (`0..2100`), `episodeNumber` (`0..5000`), `airDate` (`YYYY-MM-DD`) | 12h / 4h *(7d / 24h if Ended)* |
| `/v4/series/{id}/episodes/{season_type}/{lang}` | `page` (`0..49`, default `0`) | 12h / 4h *(7d / 24h if Ended)* |
| `/v4/search` | `query` (**required**; `q` accepted as alias), `type` (`series` only), `year`, `limit` (`1..50`), `offset` (`0..200`), `primaryLanguage` | 2h / 1h |
| `/v4/search/remoteid/{remote_id}` | *(none)* | 24h / 6h |
| `/v4/updates` | `since` (**required**, within 90d), `type` (`series`, `episodes`, `seasons`; default `series`), `action` (`create`, `update`, `delete`), `page` (`0..20`, default `0`) | 15m / 10m |

---

## 6. Rate Limits, Backoff & Diagnostics

- **Per-IP rate limits** (IPv6 clients share a `/64` bucket):
  - **Cache hits:** `60 RPS` (burst `120`)
  - **Cache misses:** `8 RPS` (burst `20`)
  - **High-cardinality search & discover misses (`/3/search/*`, `/3/discover/movie`, `/3/discover/tv`, `/v4/search`):** `6 RPS` (burst `20`) on origin misses only (origin cache `HIT`s bypass the search limiter; Cloudflare Free edge caps search/discover at `80 req / 10s`)
- **Bulk library scan pacing:** During initial imports of large/obscure libraries (high miss rate), cap client concurrency to **4–6 RPS** and bundle sub-resources via `append_to_response` instead of making separate calls.
- **Search-as-you-type debouncing:** Debounce `/3/search/*` and `/v4/search` requests by **300–500ms** with a **2–3 character minimum**.
- **User-Agent & browser headers:** Always send `User-Agent: Marquee/<semver>` and **never** send browser `Origin` or `Referer` headers on `/3/*`, `/v4/*`, or programmatic `/oauth/*` API routes (the relay rejects `Origin`/`Referer` hotlinking with `403 Forbidden`, and `/3/*` + `/v4/*` require the `Marquee/` User-Agent prefix).
- **Error & retry handling:**
  - **`429 Too Many Requests` / `503 Service Unavailable`:** Always check the `Retry-After` header and retry with exponential backoff + random jitter.
  - **`404 Not Found`:** Upstream `404`s are negatively cached (`30m–6h`); do not aggressively retry `404` responses in a tight loop.
  - **`502 Bad Gateway` / `504 Gateway Timeout`:** Retry with backoff (note that when an older cached copy exists, the relay automatically returns `200 OK` with `X-Marquee-Cache: STALE-IF-ERROR` instead of failing).
- **Debugging headers:** Inspect `CF-Cache-Status` (Cloudflare Tier-0) and `X-Marquee-Cache` (`HIT-L1`, `HIT-L2`, `STALE`, `STALE-IF-ERROR`, `COALESCED`, `MISS`) during QA to verify cache hit rates.

---

## 7. OAuth Broker (`/oauth/*`)

- **Discovery:** Call `GET /oauth/providers` to check which providers (`trakt`, `tmdb`, `simkl`, `anilist`, `mal`, `mdblist`) are configured on the relay (`503 {"error":"provider_not_configured"}` if disabled).
- **Private relay mode:** If `RELAY_AUTH_TOKEN` is configured, include `Authorization: Bearer <token>` on programmatic `/oauth/*` JSON routes (`/providers`, `/start`, `/poll`, `/device/*`, `/refresh`). Browser redirect targets (`/done`, `/callback`) remain public.
- **Rate limits & security:** `30 req/min` (burst `6`) for `/start`, `/device/code`, `/refresh`; `60 req/min` (burst `12`) for `/poll`, `/device/token`, `/callback`, `/done`, `/providers`. All `/oauth/*` responses set `Cache-Control: no-store`; `POST` bodies are capped at 4 KiB and must be empty or `Content-Type: application/json`.
