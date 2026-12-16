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
use tower_http::compression::CompressionLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{debug, warn};

use crate::allowlist::{AllowlistError, CanonicalRequest, canonicalize_tmdb_request};
use crate::cache::{CacheStore, CacheTier, CachedEntry, unix_now};
use crate::config::Config;
use crate::limiter::{Limiters, extract_client_ip};
use crate::metrics::Metrics;
use crate::singleflight::{SharedSingleflight, Singleflight};
use crate::upstream::UpstreamClient;

#[derive(Clone)]
pub struct AppState {
    pub cache: CacheStore,
    pub upstream: UpstreamClient,
    pub limiters: Limiters,
    pub singleflight: SharedSingleflight<Arc<CachedEntry>>,
    pub metrics: Arc<Metrics>,
    pub trust_cf_header: bool,
    pub relay_auth_token: Option<SecretString>,
    pub metrics_token: Option<SecretString>,
}

impl AppState {
    pub async fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let cache = CacheStore::open(&cfg.cache_db_path, cfg.l1_max_bytes, cfg.l2_max_bytes).await?;
        let upstream = UpstreamClient::new(
            cfg.upstream_base_url.clone(),
            cfg.tmdb_api_token.clone(),
            cfg.upstream_timeout,
        )?;
        let limiters = Limiters::new(
            cfg.upstream_rps,
            cfg.upstream_burst,
            cfg.ip_hit_rps,
            cfg.ip_hit_burst,
            cfg.ip_miss_rps,
            cfg.ip_miss_burst,
        );
        Ok(Self {
            cache,
            upstream,
            limiters,
            singleflight: Arc::new(Singleflight::new()),
            metrics: Arc::new(Metrics::new()),
            trust_cf_header: cfg.trust_cf_header,
            relay_auth_token: cfg.relay_auth_token.clone(),
            metrics_token: cfg.metrics_token.clone(),
        })
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(root_info))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .route("/3/{*path}", get(proxy_tmdb))
        .layer(CompressionLayer::new())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            Duration::from_secs(25),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn root_info() -> Json<serde_json::Value> {
    Json(json!({
        "service": "marquee-tmdb-relay",
        "version": env!("CARGO_PKG_VERSION"),
        "attribution": "This product uses the TMDB API but is not endorsed or certified by TMDB."
    }))
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "ok": true,
        "service": "marquee-tmdb-relay",
        "version": env!("CARGO_PKG_VERSION"),
        "l1_entries": state.cache.l1_entry_count(),
        "l1_bytes": state.cache.l1_weighted_size(),
    }))
}

async fn metrics_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<crate::metrics::MetricsSnapshot>, StatusCode> {
    if let Some(ref expected) = state.metrics_token
        && !verify_bearer(&headers, expected)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let l2_entries = state.cache.entry_count().await;
    let l2_bytes = state.cache.db_size_bytes().await.unwrap_or(0);
    let snap = state.metrics.snapshot(
        state.cache.l1_entry_count(),
        state.cache.l1_weighted_size(),
        l2_entries,
        l2_bytes,
    );
    Ok(Json(snap))
}

async fn proxy_tmdb(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(raw_path): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    Metrics::inc(&state.metrics.requests_total);

    if let Some(ref expected) = state.relay_auth_token
        && !verify_bearer(&headers, expected)
    {
        Metrics::inc(&state.metrics.rejected_unauthorized);
        return json_error(StatusCode::UNAUTHORIZED, "Invalid or missing relay token");
    }

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0), state.trust_cf_header);
    if !state.limiters.check_ip_hit(client_ip) {
        Metrics::inc(&state.metrics.rate_limited_hit);
        return rate_limited_response(1);
    }

    let canonical = match canonicalize_tmdb_request(&raw_path, raw_query.as_deref()) {
        Ok(c) => c,
        Err(AllowlistError::NotFound(msg)) => {
            Metrics::inc(&state.metrics.rejected_not_found);
            return json_error(StatusCode::NOT_FOUND, msg);
        }
        Err(AllowlistError::BadRequest(msg)) => {
            Metrics::inc(&state.metrics.rejected_bad_request);
            return json_error(StatusCode::BAD_REQUEST, &msg);
        }
    };

    let now = unix_now();

    if let Some(hit) = state.cache.get(&canonical.cache_key, now).await {
        if !hit.is_stale {
            let label = match hit.tier {
                CacheTier::L1 => {
                    Metrics::inc(&state.metrics.hits_l1);
                    "HIT-L1"
                }
                CacheTier::L2 => {
                    Metrics::inc(&state.metrics.hits_l2);
                    "HIT-L2"
                }
            };
            return build_cached_response(&hit.entry, &canonical, label);
        }

        // Stale-while-revalidate: serve stale immediately, trigger one background refresh.
        Metrics::inc(&state.metrics.hits_stale);
        spawn_background_revalidate(state.clone(), canonical.clone());
        return build_cached_response(&hit.entry, &canonical, "STALE");
    }

    // Cache miss — enforce stricter per-IP miss rate limit.
    if !state.limiters.check_ip_miss(client_ip) {
        Metrics::inc(&state.metrics.rate_limited_miss);
        return rate_limited_response(2);
    }

    Metrics::inc(&state.metrics.misses);

    let state_for_work = state.clone();
    let canonical_for_work = canonical.clone();
    let (result, coalesced) = state
        .singleflight
        .work(&canonical.cache_key, || async move {
            fetch_and_store(&state_for_work, &canonical_for_work).await
        })
        .await;

    if coalesced {
        Metrics::inc(&state.metrics.singleflight_coalesced);
    }

    match result {
        Ok(entry) => {
            let label = if coalesced { "COALESCED" } else { "MISS" };
            build_cached_response(&entry, &canonical, label)
        }
        Err(err) => {
            warn!(error = %err, cache_key = %canonical.cache_key, "Upstream TMDB fetch failed");
            json_error(StatusCode::BAD_GATEWAY, "Upstream TMDB request failed")
        }
    }
}

fn spawn_background_revalidate(state: AppState, canonical: CanonicalRequest) {
    tokio::spawn(async move {
        if state.singleflight.is_inflight(&canonical.cache_key).await {
            return;
        }
        let state_inner = state.clone();
        let canonical_inner = canonical.clone();
        let (res, _) = state
            .singleflight
            .work(&canonical.cache_key, || async move {
                fetch_and_store(&state_inner, &canonical_inner).await
            })
            .await;
        match res {
            Ok(_) => debug!(cache_key = %canonical.cache_key, "Background SWR refresh succeeded"),
            Err(e) => warn!(error = %e, cache_key = %canonical.cache_key, "Background SWR refresh failed"),
        }
    });
}

async fn fetch_and_store(
    state: &AppState,
    canonical: &CanonicalRequest,
) -> Result<Arc<CachedEntry>, String> {
    state.limiters.wait_upstream().await;
    Metrics::inc(&state.metrics.upstream_requests);

    let upstream_resp = match state.upstream.fetch(canonical).await {
        Ok(r) => r,
        Err(e) => {
            Metrics::inc(&state.metrics.upstream_errors);
            return Err(e.to_string());
        }
    };

    let now = unix_now();
    let (fresh_ttl, swr_ttl) = if upstream_resp.status_code == 404 {
        (canonical.policy.negative_404_ttl_secs, 0)
    } else {
        (
            canonical.policy.fresh_ttl_secs,
            canonical.policy.swr_ttl_secs,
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
        .map_err(|e| e.to_string())?,
    );

    state.cache.put(canonical.cache_key.clone(), entry.clone()).await;
    Ok(entry)
}

fn build_cached_response(
    entry: &CachedEntry,
    canonical: &CanonicalRequest,
    cache_status: &'static str,
) -> Response<Body> {
    let body = match entry.decompress_body() {
        Ok(b) => b,
        Err(e) => {
            warn!(error = %e, "Failed to decompress cached JSON payload");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Cache decode error");
        }
    };

    let status = StatusCode::from_u16(entry.status_code).unwrap_or(StatusCode::OK);
    let cache_control = canonical.policy.cache_control_header(entry.status_code);

    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(cc) = HeaderValue::from_str(&cache_control) {
        headers.insert(header::CACHE_CONTROL, cc);
    }
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    headers.insert("x-marquee-cache", HeaderValue::from_static(cache_status));
    resp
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
