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

use crate::allowlist::{
    AllowlistError, CanonicalRequest, canonicalize_tmdb_request, canonicalize_tvdb_request,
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

#[derive(Clone)]
pub struct AppState {
    pub cache: CacheStore,
    pub tmdb_upstream: Option<UpstreamClient>,
    pub tvdb_upstream: Option<TvdbUpstreamClient>,
    pub limiters: Limiters,
    pub singleflight: SharedSingleflight<Arc<CachedEntry>>,
    pub metrics: Arc<Metrics>,
    pub upstream_timeout: Duration,
    pub trust_cf_header: bool,
    pub relay_auth_token: Option<SecretString>,
    pub metrics_token: Option<SecretString>,
}

impl AppState {
    pub async fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let cache = CacheStore::open(&cfg.cache_db_path, cfg.l1_max_bytes, cfg.l2_max_bytes).await?;
        let tmdb_upstream = match &cfg.tmdb_api_token {
            Some(tok) => Some(UpstreamClient::new(
                cfg.upstream_base_url.clone(),
                tok.clone(),
                cfg.upstream_timeout,
            )?),
            None => None,
        };
        let tvdb_upstream = match &cfg.tvdb_api_key {
            Some(key) => Some(TvdbUpstreamClient::new(
                cfg.tvdb_upstream_base_url.clone(),
                key.clone(),
                cfg.tvdb_pin.clone(),
                cfg.upstream_timeout,
            )?),
            None => None,
        };
        let limiters = Limiters::new(
            cfg.upstream_rps,
            cfg.upstream_burst,
            cfg.tvdb_upstream_rps,
            cfg.tvdb_upstream_burst,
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
            metrics: Arc::new(Metrics::new()),
            upstream_timeout: cfg.upstream_timeout,
            trust_cf_header: cfg.trust_cf_header,
            relay_auth_token: cfg.relay_auth_token.clone(),
            metrics_token: cfg.metrics_token.clone(),
        })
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
    (
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        )],
        Json(json!({
            "ok": true,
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
    (
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        )],
        Json(snap),
    )
        .into_response()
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

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0), state.trust_cf_header);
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

    let client_accepts_gzip = accepts_gzip(&headers);
    let now = unix_now();

    if let Some(hit) = state.cache.get(&canonical.cache_key, now).await {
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
                is_private,
                client_accepts_gzip,
            );
        }

        // Stale-while-revalidate: serve stale immediately, trigger one background refresh.
        Metrics::inc(&pm.hits_stale);
        spawn_background_revalidate(state.clone(), provider, canonical.clone());
        return build_cached_response(
            &hit.entry,
            &canonical,
            "STALE",
            true,
            is_private,
            client_accepts_gzip,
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
                is_private,
                client_accepts_gzip,
            )
        }
        Err(err) => {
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

fn spawn_background_revalidate(
    state: AppState,
    provider: ProviderKind,
    canonical: CanonicalRequest,
) {
    tokio::spawn(async move {
        if state.singleflight.is_inflight(&canonical.cache_key) {
            return;
        }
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
            Err(e) => warn!(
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
) -> Result<Arc<CachedEntry>, String> {
    let pm = provider.metrics(&state.metrics);
    match provider {
        ProviderKind::Tmdb => state.limiters.wait_tmdb_upstream().await,
        ProviderKind::Tvdb => state.limiters.wait_tvdb_upstream().await,
    }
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
    is_stale: bool,
    is_private: bool,
    client_accepts_gzip: bool,
) -> Response<Body> {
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
    let cache_control =
        canonical
            .policy
            .cache_control_header(entry.status_code, is_stale, is_private);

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
    if let Ok(cc) = HeaderValue::from_str(&cache_control) {
        headers.insert(header::CACHE_CONTROL, cc);
    }
    headers.insert(
        header::VARY,
        if is_private {
            HeaderValue::from_static("Accept-Encoding, Authorization")
        } else {
            HeaderValue::from_static("Accept-Encoding")
        },
    );
    headers.insert("x-marquee-cache", HeaderValue::from_static(cache_status));
    resp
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
}
