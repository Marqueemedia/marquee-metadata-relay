use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::response::{IntoResponse, Json};
use axum::routing::get;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use tokio_util::task::TaskTracker;
use tower_http::compression::CompressionLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{debug, warn};
use url::form_urlencoded;

use crate::allowlist::{
    AllowlistError, CachePolicy, CanonicalRequest, canonicalize_tmdb_request,
    canonicalize_tvdb_request,
};
use crate::cache::{CacheStore, CacheTier, CachedEntry, unix_now};
use crate::config::Config;
use crate::limiter::{Limiters, extract_client_ip};
use crate::metrics::{Metrics, ProviderMetrics};
use crate::singleflight::{SharedSingleflight, Singleflight};
use crate::tvdb_upstream::TvdbUpstreamClient;
use crate::upstream::UpstreamClient;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderKind {
    Tmdb,
    Tvdb,
}

impl ProviderKind {
    fn label(self) -> &'static str {
        match self {
            Self::Tmdb => "TMDB",
            Self::Tvdb => "TVDB",
        }
    }

    fn metrics(self, metrics: &Metrics) -> &ProviderMetrics {
        match self {
            Self::Tmdb => &metrics.tmdb,
            Self::Tvdb => &metrics.tvdb,
        }
    }
}

#[derive(Debug, Clone)]
pub enum FetchError {
    Overloaded,
    Upstream(String),
}

impl From<String> for FetchError {
    fn from(s: String) -> Self {
        Self::Upstream(s)
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cache: CacheStore,
    pub tmdb_upstream: Option<UpstreamClient>,
    pub tvdb_upstream: Option<TvdbUpstreamClient>,
    pub limiters: Limiters,
    pub singleflight: SharedSingleflight<Arc<CachedEntry>, FetchError>,
    pub metrics: Arc<Metrics>,
    pub tasks: TaskTracker,
    pub upstream_timeout: Duration,
    pub trust_cf_header: bool,
    pub trust_xff_header: bool,
    pub relay_auth_token: Option<SecretString>,
    pub metrics_token: Option<SecretString>,
}

impl AppState {
    pub async fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let tasks = TaskTracker::new();
        let metrics = Arc::new(Metrics::new());
        let cache = CacheStore::open(
            &cfg.cache_db_path,
            cfg.l1_max_bytes,
            cfg.l2_max_bytes,
        )
        .await?;
        let tmdb_upstream = match &cfg.tmdb_api_token {
            Some(tok) => Some(UpstreamClient::new(
                cfg.upstream_base_url.clone(),
                tok.clone(),
                cfg.upstream_timeout,
                Arc::clone(&metrics),
            )?),
            None => None,
        };
        let tvdb_upstream = match &cfg.tvdb_api_key {
            Some(key) => Some(TvdbUpstreamClient::new(
                cfg.tvdb_upstream_base_url.clone(),
                key.clone(),
                cfg.tvdb_pin.clone(),
                cfg.upstream_timeout,
                Arc::clone(&metrics),
            )?),
            None => None,
        };
        let limiters = Limiters::new(
            cfg.upstream_rps,
            cfg.upstream_burst,
            cfg.tvdb_upstream_rps,
            cfg.tvdb_upstream_burst,
            cfg.max_inflight_tmdb,
            cfg.max_inflight_tvdb,
            cfg.max_concurrent_swr,
            cfg.upstream_max_wait,
            cfg.ip_hit_rps,
            cfg.ip_hit_burst,
            cfg.ip_miss_rps,
            cfg.ip_miss_burst,
        );
        Ok(Self {
            cache,
            tmdb_upstream,
            tvdb_upstream,
            limiters,
            singleflight: Arc::new(Singleflight::new()),
            metrics,
            tasks,
            upstream_timeout: cfg.upstream_timeout,
            trust_cf_header: cfg.trust_cf_header,
            trust_xff_header: cfg.trust_xff_header,
            relay_auth_token: cfg.relay_auth_token.clone(),
            metrics_token: cfg.metrics_token.clone(),
        })
    }

    /// Gracefully drains background SWR/touch tasks and checkpoints SQLite WAL.
    pub async fn shutdown(&self) {
        self.tasks.close();
        if tokio::time::timeout(Duration::from_secs(5), self.tasks.wait())
            .await
            .is_err()
        {
            warn!("Timed out waiting for background relay tasks during shutdown");
        }
        self.cache.shutdown().await;
    }
}

pub fn build_router(state: AppState) -> Router {
    // Allow headroom for a single 429 retry (up to 10s backoff) or TVDB login + retry.
    let request_timeout = (state.upstream_timeout.saturating_mul(2) + Duration::from_secs(12))
        .max(Duration::from_secs(25));

    Router::new()
        .route("/", get(root_info))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .route("/3/{*path}", get(proxy_tmdb))
        .route("/v4/{*path}", get(proxy_tvdb))
        .layer(CompressionLayer::new())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            request_timeout,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn root_info(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        )],
        Json(json!({
            "service": "marquee-metadata-relay",
            "version": env!("CARGO_PKG_VERSION"),
            "providers": {
                "tmdb": state.tmdb_upstream.is_some(),
                "tvdb": state.tvdb_upstream.is_some(),
            },
            "attribution": [
                "This product uses the TMDB API but is not endorsed or certified by TMDB.",
                "TV series metadata and artwork provided by TheTVDB (https://thetvdb.com/)."
            ]
        })),
    )
}

async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = state.cache.health_check().await.is_ok();
    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        )],
        Json(json!({
            "ok": db_ok,
            "db_ok": db_ok,
            "service": "marquee-metadata-relay",
            "version": env!("CARGO_PKG_VERSION"),
            "tmdb_enabled": state.tmdb_upstream.is_some(),
            "tvdb_enabled": state.tvdb_upstream.is_some(),
            "l1_entries": state.cache.l1_entry_count(),
            "l1_bytes": state.cache.l1_weighted_size(),
        })),
    )
}

async fn metrics_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    if let Some(ref expected) = state.metrics_token
        && !verify_bearer(&headers, expected)
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            )],
        )
            .into_response();
    }

    let l2_entries = state.cache.entry_count().await;
    let l2_bytes = state.cache.db_size_bytes().await.unwrap_or(0);
    let snap = state.metrics.snapshot(
        state.cache.l1_entry_count(),
        state.cache.l1_weighted_size(),
        l2_entries,
        l2_bytes,
    );

    if wants_prometheus(&headers, raw_query.as_deref()) {
        return (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store"),
                ),
            ],
            snap.to_prometheus_text(),
        )
            .into_response();
    }

    (
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        )],
        Json(snap),
    )
        .into_response()
}

fn wants_prometheus(headers: &HeaderMap, raw_query: Option<&str>) -> bool {
    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            if k == "format" && (v.eq_ignore_ascii_case("prometheus") || v.eq_ignore_ascii_case("prom")) {
                return true;
            }
        }
    }
    if let Some(accept) = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
    {
        let low = accept.to_ascii_lowercase();
        if (low.contains("text/plain") || low.contains("application/openmetrics-text"))
            && !low.contains("application/json")
        {
            return true;
        }
    }
    false
}

async fn proxy_tmdb(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(raw_path): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    proxy_provider(
        state,
        ProviderKind::Tmdb,
        peer,
        headers,
        raw_path,
        raw_query,
    )
    .await
}

async fn proxy_tvdb(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(raw_path): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    proxy_provider(
        state,
        ProviderKind::Tvdb,
        peer,
        headers,
        raw_path,
        raw_query,
    )
    .await
}

async fn proxy_provider(
    state: AppState,
    provider: ProviderKind,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    raw_path: String,
    raw_query: Option<String>,
) -> Response<Body> {
    let pm = provider.metrics(&state.metrics);
    Metrics::inc(&pm.requests_total);

    let is_private = state.relay_auth_token.is_some();
    if let Some(ref expected) = state.relay_auth_token
        && !verify_bearer(&headers, expected)
    {
        Metrics::inc(&pm.rejected_unauthorized);
        return json_error(StatusCode::UNAUTHORIZED, "Invalid or missing relay token");
    }

    let enabled = match provider {
        ProviderKind::Tmdb => state.tmdb_upstream.is_some(),
        ProviderKind::Tvdb => state.tvdb_upstream.is_some(),
    };
    if !enabled {
        Metrics::inc(&pm.rejected_unavailable);
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("{} relay is not configured on this instance", provider.label()),
        );
    }

    let client_ip = extract_client_ip(
        &headers,
        peer.map(|Extension(c)| c.0),
        state.trust_cf_header,
        state.trust_xff_header,
    );
    if !state.limiters.check_ip_hit(client_ip) {
        Metrics::inc(&pm.rate_limited_hit);
        return rate_limited_response(1);
    }

    let canonical_res = match provider {
        ProviderKind::Tmdb => canonicalize_tmdb_request(&raw_path, raw_query.as_deref()),
        ProviderKind::Tvdb => canonicalize_tvdb_request(&raw_path, raw_query.as_deref()),
    };
    let canonical = match canonical_res {
        Ok(c) => c,
        Err(AllowlistError::NotFound(msg)) => {
            Metrics::inc(&pm.rejected_not_found);
            return json_error(StatusCode::NOT_FOUND, msg);
        }
        Err(AllowlistError::BadRequest(msg)) => {
            Metrics::inc(&pm.rejected_bad_request);
            return json_error(StatusCode::BAD_REQUEST, &msg);
        }
    };

    let now = unix_now();

    if let Some(hit) = state
        .cache
        .get(&canonical.cache_key, now, canonical.policy.persist_l2)
        .await
    {
        if !hit.is_stale {
            let label = match hit.tier {
                CacheTier::L1 => {
                    Metrics::inc(&pm.hits_l1);
                    "HIT-L1"
                }
                CacheTier::L2 => {
                    Metrics::inc(&pm.hits_l2);
                    "HIT-L2"
                }
            };
            return build_cached_response(
                &hit.entry,
                &canonical,
                label,
                false,
                false,
                is_private,
                &headers,
                pm,
            );
        }

        // Stale-while-revalidate: serve stale immediately, trigger one bounded background refresh.
        Metrics::inc(&pm.hits_stale);
        spawn_background_revalidate(state.clone(), provider, canonical.clone());
        return build_cached_response(
            &hit.entry,
            &canonical,
            "STALE",
            true,
            false,
            is_private,
            &headers,
            pm,
        );
    }

    // Cache miss — enforce stricter per-IP miss rate limit.
    if !state.limiters.check_ip_miss(client_ip) {
        Metrics::inc(&pm.rate_limited_miss);
        return rate_limited_response(2);
    }

    Metrics::inc(&pm.misses);

    let state_for_work = state.clone();
    let canonical_for_work = canonical.clone();
    let (result, coalesced) = state
        .singleflight
        .work(&canonical.cache_key, move || async move {
            fetch_and_store(&state_for_work, provider, &canonical_for_work).await
        })
        .await;

    if coalesced {
        Metrics::inc(&pm.singleflight_coalesced);
    }

    match result {
        Ok(entry) => {
            let label = if coalesced { "COALESCED" } else { "MISS" };
            build_cached_response(
                &entry,
                &canonical,
                label,
                false,
                false,
                is_private,
                &headers,
                pm,
            )
        }
        Err(fetch_err) => {
            // Stale-if-error: if an older 200 OK copy is still in SQLite, serve it instead of 502/503.
            if canonical.policy.persist_l2
                && let Some(fallback) = state.cache.get_stale_fallback(&canonical.cache_key).await
            {
                Metrics::inc(&pm.hits_stale_if_error);
                warn!(
                    provider = provider.label(),
                    cache_key = %canonical.cache_key,
                    "Serving STALE-IF-ERROR fallback after upstream failure"
                );
                return build_cached_response(
                    &fallback,
                    &canonical,
                    "STALE-IF-ERROR",
                    false,
                    true,
                    is_private,
                    &headers,
                    pm,
                );
            }

            match fetch_err {
                FetchError::Overloaded => {
                    Metrics::inc(&pm.shed_overloaded);
                    overloaded_response(2)
                }
                FetchError::Upstream(err) => {
                    warn!(
                        provider = provider.label(),
                        error = %err,
                        cache_key = %canonical.cache_key,
                        "Upstream fetch failed"
                    );
                    json_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("Upstream {} request failed", provider.label()),
                    )
                }
            }
        }
    }
}

fn spawn_background_revalidate(
    state: AppState,
    provider: ProviderKind,
    canonical: CanonicalRequest,
) {
    if state.singleflight.is_inflight(&canonical.cache_key) {
        return;
    }
    let Some(swr_permit) = state.limiters.try_acquire_swr() else {
        debug!(
            provider = provider.label(),
            cache_key = %canonical.cache_key,
            "Skipping background SWR refresh: concurrency cap reached"
        );
        return;
    };

    let tasks = state.tasks.clone();
    tasks.spawn(async move {
        let _swr_permit = swr_permit;
        let state_inner = state.clone();
        let canonical_inner = canonical.clone();
        let (res, _) = state
            .singleflight
            .work(&canonical.cache_key, move || async move {
                fetch_and_store(&state_inner, provider, &canonical_inner).await
            })
            .await;
        match res {
            Ok(_) => debug!(
                provider = provider.label(),
                cache_key = %canonical.cache_key,
                "Background SWR refresh succeeded"
            ),
            Err(FetchError::Overloaded) => debug!(
                provider = provider.label(),
                cache_key = %canonical.cache_key,
                "Background SWR refresh deferred due to upstream backlog"
            ),
            Err(FetchError::Upstream(e)) => warn!(
                provider = provider.label(),
                error = %e,
                cache_key = %canonical.cache_key,
                "Background SWR refresh failed"
            ),
        }
    });
}

async fn fetch_and_store(
    state: &AppState,
    provider: ProviderKind,
    canonical: &CanonicalRequest,
) -> Result<Arc<CachedEntry>, FetchError> {
    let pm = provider.metrics(&state.metrics);
    let _permit = match provider {
        ProviderKind::Tmdb => state.limiters.acquire_tmdb_upstream().await,
        ProviderKind::Tvdb => state.limiters.acquire_tvdb_upstream().await,
    }
    .ok_or(FetchError::Overloaded)?;

    Metrics::inc(&pm.upstream_requests);

    let upstream_res = match provider {
        ProviderKind::Tmdb => match &state.tmdb_upstream {
            Some(client) => client.fetch(canonical).await,
            None => Err(anyhow::anyhow!("TMDB upstream is not configured")),
        },
        ProviderKind::Tvdb => match &state.tvdb_upstream {
            Some(client) => client.fetch(canonical).await,
            None => Err(anyhow::anyhow!("TVDB upstream is not configured")),
        },
    };

    let upstream_resp = match upstream_res {
        Ok(r) => r,
        Err(e) => {
            Metrics::inc(&pm.upstream_errors);
            return Err(FetchError::Upstream(e.to_string()));
        }
    };

    let now = unix_now();
    let effective_policy = if upstream_resp.status_code == 200 {
        select_effective_policy(
            provider,
            &canonical.upstream_path,
            canonical.policy,
            &upstream_resp.body,
            now,
        )
    } else {
        canonical.policy
    };
    let (fresh_ttl, swr_ttl) = if upstream_resp.status_code == 404 {
        (effective_policy.negative_404_ttl_secs, 0)
    } else {
        (
            effective_policy.fresh_ttl_secs,
            effective_policy.swr_ttl_secs,
        )
    };

    let entry = Arc::new(
        CachedEntry::from_plain_json(
            upstream_resp.status_code,
            &upstream_resp.body,
            now,
            fresh_ttl,
            swr_ttl,
        )
        .map_err(|e| FetchError::Upstream(e.to_string()))?,
    );

    state
        .cache
        .put(
            canonical.cache_key.clone(),
            entry.clone(),
            effective_policy.persist_l2,
        )
        .await;
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
fn build_cached_response(
    entry: &CachedEntry,
    canonical: &CanonicalRequest,
    cache_status: &'static str,
    is_stale: bool,
    is_stale_if_error: bool,
    is_private: bool,
    req_headers: &HeaderMap,
    pm: &ProviderMetrics,
) -> Response<Body> {
    let response_policy = if entry.status_code == 200
        && entry.fresh_ttl_secs() >= CachePolicy::IMMUTABLE_7D.fresh_ttl_secs
    {
        CachePolicy::IMMUTABLE_7D
    } else {
        canonical.policy
    };
    let cache_control = response_policy.cache_control_header(
        entry.status_code,
        is_stale,
        is_stale_if_error,
        is_private,
    );
    let vary_val = if is_private {
        HeaderValue::from_static("Accept-Encoding, Authorization")
    } else {
        HeaderValue::from_static("Accept-Encoding")
    };

    let etag = (entry.status_code == 200).then(|| entry.etag());
    if let Some(ref tag) = etag
        && if_none_match_matches(req_headers, tag)
    {
        Metrics::inc(&pm.not_modified_304);
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        let headers = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(tag) {
            headers.insert(header::ETAG, v);
        }
        if let Ok(cc) = HeaderValue::from_str(&cache_control) {
            headers.insert(header::CACHE_CONTROL, cc);
        }
        headers.insert(header::VARY, vary_val);
        headers.insert("x-marquee-cache", HeaderValue::from_static(cache_status));
        return resp;
    }

    let client_accepts_gzip = accepts_gzip(req_headers);
    let (body, already_gzipped) = if client_accepts_gzip {
        // Zero-copy passthrough of cached gzip bytes; CompressionLayer skips responses
        // that already carry `Content-Encoding`.
        (entry.body_gzip.clone(), true)
    } else {
        match entry.decompress_body() {
            Ok(b) => (b, false),
            Err(e) => {
                warn!(error = %e, "Failed to decompress cached JSON payload");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Cache decode error");
            }
        }
    };

    let status = StatusCode::from_u16(entry.status_code).unwrap_or(StatusCode::OK);
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if already_gzipped {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if let Some(ref tag) = etag
        && let Ok(v) = HeaderValue::from_str(tag)
    {
        headers.insert(header::ETAG, v);
    }
    if let Ok(cc) = HeaderValue::from_str(&cache_control) {
        headers.insert(header::CACHE_CONTROL, cc);
    }
    headers.insert(header::VARY, vary_val);
    headers.insert("x-marquee-cache", HeaderValue::from_static(cache_status));
    resp
}

fn if_none_match_matches(headers: &HeaderMap, current_etag: &str) -> bool {
    let target = strip_weak_prefix(current_etag);
    for raw in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(val) = raw.to_str() else {
            continue;
        };
        for candidate in val.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" || strip_weak_prefix(trimmed) == target {
                return true;
            }
        }
    }
    false
}

fn strip_weak_prefix(tag: &str) -> &str {
    let t = tag.trim();
    t.strip_prefix("W/")
        .or_else(|| t.strip_prefix("w/"))
        .unwrap_or(t)
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    for raw in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(val) = raw.to_str() else {
            continue;
        };
        for item in val.split(',') {
            let mut parts = item.split(';');
            let encoding = parts.next().unwrap_or("").trim();
            if !encoding.eq_ignore_ascii_case("gzip") && !encoding.eq_ignore_ascii_case("x-gzip") {
                continue;
            }
            let mut q_zero = false;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && v.trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
                {
                    q_zero = true;
                }
            }
            if !q_zero {
                return true;
            }
        }
    }
    false
}

fn json_error(status: StatusCode, message: &str) -> Response<Body> {
    (
        status,
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        )],
        Json(json!({
            "status_code": status.as_u16(),
            "status_message": message,
        })),
    )
        .into_response()
}

fn rate_limited_response(retry_after_secs: u64) -> Response<Body> {
    let mut resp = json_error(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

fn overloaded_response(retry_after_secs: u64) -> Response<Body> {
    let mut resp = json_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Upstream queue busy; retry shortly",
    );
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

fn verify_bearer(headers: &HeaderMap, expected: &SecretString) -> bool {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")) else {
        return false;
    };
    constant_time_eq(token.trim().as_bytes(), expected.expose_secret().as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(serde::Deserialize)]
struct TmdbMovieMeta {
    release_date: Option<String>,
    status: Option<String>,
}

#[derive(serde::Deserialize)]
struct TmdbTvMeta {
    status: Option<String>,
}

#[derive(serde::Deserialize)]
struct TvdbStatusObj {
    name: Option<String>,
}

#[derive(serde::Deserialize)]
struct TvdbSeriesExtendedData {
    status: Option<TvdbStatusObj>,
}

#[derive(serde::Deserialize)]
struct TvdbSeriesExtendedMeta {
    data: Option<TvdbSeriesExtendedData>,
}

#[derive(serde::Deserialize)]
struct TvdbEpisodesInnerData {
    series: Option<TvdbSeriesExtendedData>,
}

#[derive(serde::Deserialize)]
struct TvdbEpisodesMeta {
    data: Option<TvdbEpisodesInnerData>,
}

/// Promotes older catalog movies (> 1 year since release) and ended/canceled TV shows to
/// `CachePolicy::IMMUTABLE_7D` (7d origin fresh / 30d SWR / 24h edge) to cut upstream refreshes.
fn select_effective_policy(
    provider: ProviderKind,
    upstream_path: &str,
    base: CachePolicy,
    body: &[u8],
    now_unix: i64,
) -> CachePolicy {
    match provider {
        ProviderKind::Tmdb => {
            if upstream_path.starts_with("/movie/")
                && upstream_path != "/movie/upcoming"
                && !upstream_path.ends_with("/recommendations")
                && let Ok(meta) = serde_json::from_slice::<TmdbMovieMeta>(body)
            {
                let in_progress = meta.status.as_deref().is_some_and(|s| {
                    matches!(
                        s.to_ascii_lowercase().as_str(),
                        "planned" | "in production" | "post production" | "rumored"
                    )
                });
                if !in_progress
                    && let Some(ref rd) = meta.release_date
                    && let Some(rel_ts) = parse_iso_date_unix(rd)
                    && now_unix.saturating_sub(rel_ts) >= 365 * 24 * 3600
                {
                    return CachePolicy::IMMUTABLE_7D;
                }
            } else if upstream_path.starts_with("/tv/")
                && upstream_path.matches('/').count() == 2
                && let Ok(meta) = serde_json::from_slice::<TmdbTvMeta>(body)
                && meta.status.as_deref().is_some_and(|s| {
                    matches!(
                        s.to_ascii_lowercase().as_str(),
                        "ended" | "canceled" | "cancelled"
                    )
                })
            {
                return CachePolicy::IMMUTABLE_7D;
            }
        }
        ProviderKind::Tvdb => {
            if upstream_path.starts_with("/series/") && upstream_path.ends_with("/extended") {
                if let Ok(meta) = serde_json::from_slice::<TvdbSeriesExtendedMeta>(body)
                    && meta
                        .data
                        .and_then(|d| d.status)
                        .and_then(|s| s.name)
                        .is_some_and(|n| n.eq_ignore_ascii_case("ended"))
                {
                    return CachePolicy::IMMUTABLE_7D;
                }
            } else if upstream_path.starts_with("/series/")
                && upstream_path.contains("/episodes/")
                && let Ok(meta) = serde_json::from_slice::<TvdbEpisodesMeta>(body)
                && meta
                    .data
                    .and_then(|d| d.series)
                    .and_then(|s| s.status)
                    .and_then(|s| s.name)
                    .is_some_and(|n| n.eq_ignore_ascii_case("ended"))
            {
                return CachePolicy::IMMUTABLE_7D;
            }
        }
    }
    base
}

fn parse_iso_date_unix(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_accept_encoding_gzip_with_q_values() {
        let mut h = HeaderMap::new();
        assert!(!accepts_gzip(&h));

        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("br, gzip"));
        assert!(accepts_gzip(&h));

        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0, br;q=1.0"),
        );
        assert!(!accepts_gzip(&h));

        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0.5"),
        );
        assert!(accepts_gzip(&h));
    }

    #[test]
    fn matches_weak_etags_per_rfc9110() {
        let mut h = HeaderMap::new();
        h.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("\"1700000000-42\""),
        );
        assert!(if_none_match_matches(&h, "W/\"1700000000-42\""));
        assert!(!if_none_match_matches(&h, "W/\"1700000000-99\""));

        h.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"1-2\", W/\"1700000000-42\""),
        );
        assert!(if_none_match_matches(&h, "W/\"1700000000-42\""));
    }

    #[test]
    fn promotes_old_movies_and_ended_shows_to_immutable_7d_policy() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);

        let now = parse_iso_date_unix("2026-12-21").unwrap();

        // Movie from 1999 -> IMMUTABLE_7D
        let old_movie = br#"{"id":550,"status":"Released","release_date":"1999-10-15"}"#;
        assert_eq!(
            select_effective_policy(
                ProviderKind::Tmdb,
                "/movie/550",
                CachePolicy::DETAIL_24H,
                old_movie,
                now
            ),
            CachePolicy::IMMUTABLE_7D
        );

        // Movie from last month -> stays DETAIL_24H
        let new_movie = br#"{"id":999,"status":"Released","release_date":"2026-11-20"}"#;
        assert_eq!(
            select_effective_policy(
                ProviderKind::Tmdb,
                "/movie/999",
                CachePolicy::DETAIL_24H,
                new_movie,
                now
            ),
            CachePolicy::DETAIL_24H
        );

        // Ended TMDB TV show -> IMMUTABLE_7D; Returning Series -> stays DETAIL_12H
        let ended_tv = br#"{"id":1396,"status":"Ended"}"#;
        assert_eq!(
            select_effective_policy(
                ProviderKind::Tmdb,
                "/tv/1396",
                CachePolicy::DETAIL_12H,
                ended_tv,
                now
            ),
            CachePolicy::IMMUTABLE_7D
        );
        let active_tv = br#"{"id":1,"status":"Returning Series"}"#;
        assert_eq!(
            select_effective_policy(
                ProviderKind::Tmdb,
                "/tv/1",
                CachePolicy::DETAIL_12H,
                active_tv,
                now
            ),
            CachePolicy::DETAIL_12H
        );

        // Ended TVDB extended series & episodes -> IMMUTABLE_7D
        let tvdb_ended = br#"{"data":{"id":81189,"status":{"name":"Ended"}}}"#;
        assert_eq!(
            select_effective_policy(
                ProviderKind::Tvdb,
                "/series/81189/extended",
                CachePolicy::DETAIL_12H,
                tvdb_ended,
                now
            ),
            CachePolicy::IMMUTABLE_7D
        );
        let tvdb_eps_ended =
            br#"{"data":{"series":{"status":{"name":"Ended"}},"episodes":[]}}"#;
        assert_eq!(
            select_effective_policy(
                ProviderKind::Tvdb,
                "/series/81189/episodes/default",
                CachePolicy::DETAIL_12H,
                tvdb_eps_ended,
                now
            ),
            CachePolicy::IMMUTABLE_7D
        );
    }
}
