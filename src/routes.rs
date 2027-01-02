use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json};
use axum::routing::get;
use bytes::Bytes;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio_util::task::TaskTracker;
use tower_http::compression::CompressionLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{debug, info_span, warn};
use url::form_urlencoded;

use crate::allowlist::{
    AllowlistError, CachePolicy, CanonicalRequest, canonicalize_tmdb_request,
    canonicalize_tvdb_request,
};
use crate::cache::{CacheStore, CacheTier, CachedEntry, unix_now};
use crate::config::Config;
use crate::limiter::{DailyQuota, Limiters, ProviderCircuit, extract_client_ip};
use crate::metrics::{CacheOutcome, Metrics, ProviderMetrics, RuntimeGauges, SwrRefreshResult};
use crate::oauth::{OAuthBroker, oauth_router};
use crate::singleflight::{SharedSingleflight, Singleflight};
use crate::tmdb_invalidator::{TmdbDailySeen, days_from_civil};
use crate::tvdb_upstream::TvdbUpstreamClient;
use crate::upstream::{UpstreamClient, classify_upstream_error, should_trip_circuit};

const JSON_POLICY_OFFLOAD_THRESHOLD_BYTES: usize = 32 * 1024;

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

    fn circuit(self, limiters: &Limiters) -> &Arc<ProviderCircuit> {
        match self {
            Self::Tmdb => limiters.tmdb_circuit(),
            Self::Tvdb => limiters.tvdb_circuit(),
        }
    }

    fn quota(self, limiters: &Limiters) -> &Arc<DailyQuota> {
        match self {
            Self::Tmdb => limiters.tmdb_quota(),
            Self::Tvdb => limiters.tvdb_quota(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum FetchError {
    Overloaded,
    CircuitOpen(u64),
    QuotaExceeded(u64),
    Upstream(String),
}

impl From<String> for FetchError {
    fn from(s: String) -> Self {
        Self::Upstream(s)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CapacityLimits {
    pub l1_max_bytes: u64,
    pub l2_max_bytes: u64,
    pub tmdb_rps_limit: u64,
    pub tvdb_rps_limit: u64,
    pub tmdb_inflight_limit: u64,
    pub tvdb_inflight_limit: u64,
    pub swr_inflight_limit: u64,
    pub http_inflight_limit: u64,
}

#[derive(Clone)]
pub struct AppState {
    pub cache: CacheStore,
    pub tmdb_upstream: Option<UpstreamClient>,
    pub tvdb_upstream: Option<TvdbUpstreamClient>,
    pub oauth: OAuthBroker,
    pub tmdb_daily_seen: Arc<TmdbDailySeen>,
    pub limiters: Limiters,
    pub singleflight: SharedSingleflight<Arc<CachedEntry>, FetchError>,
    pub metrics: Arc<Metrics>,
    pub tasks: TaskTracker,
    pub upstream_timeout: Duration,
    pub max_concurrent_requests: usize,
    pub capacity_limits: CapacityLimits,
    pub trust_cf_header: bool,
    pub trust_xff_header: bool,
    pub block_browser_hotlink: bool,
    pub require_user_agent_prefix: Option<String>,
    pub relay_auth_token: Option<SecretString>,
    pub metrics_token: Option<SecretString>,
}

impl AppState {
    pub async fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let tasks = TaskTracker::new();
        let metrics = Arc::new(Metrics::new());
        let cache =
            CacheStore::open(&cfg.cache_db_path, cfg.l1_max_bytes, cfg.l2_max_bytes).await?;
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
            cfg.ip_search_rps,
            cfg.ip_search_burst,
            cfg.tmdb_daily_quota,
            cfg.tvdb_daily_quota,
        );
        let tmdb_upstream = match &cfg.tmdb_api_token {
            Some(tok) => Some(UpstreamClient::new(
                cfg.upstream_base_url.clone(),
                tok.clone(),
                cfg.upstream_timeout,
                Arc::clone(&metrics),
                limiters.clone(),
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
                limiters.clone(),
            )?),
            None => None,
        };
        let oauth = OAuthBroker::new(
            cfg.oauth.clone(),
            Arc::clone(&metrics),
            cfg.trust_cf_header,
            cfg.trust_xff_header,
            cfg.block_browser_hotlink,
            cfg.relay_auth_token.clone(),
        )?;
        let tmdb_daily_seen = Arc::new(TmdbDailySeen::new());
        let singleflight = Arc::new(Singleflight::with_tracker(tasks.clone()));
        let capacity_limits = CapacityLimits {
            l1_max_bytes: cfg.l1_max_bytes.max(1024 * 1024),
            l2_max_bytes: cfg.l2_max_bytes,
            tmdb_rps_limit: u64::from(cfg.upstream_rps.max(1)),
            tvdb_rps_limit: u64::from(cfg.tvdb_upstream_rps.max(1)),
            tmdb_inflight_limit: cfg.max_inflight_tmdb.max(1) as u64,
            tvdb_inflight_limit: cfg.max_inflight_tvdb.max(1) as u64,
            swr_inflight_limit: cfg.max_concurrent_swr.max(1) as u64,
            http_inflight_limit: cfg.max_concurrent_requests.max(16) as u64,
        };
        Ok(Self {
            cache,
            tmdb_upstream,
            tvdb_upstream,
            oauth,
            tmdb_daily_seen,
            limiters,
            singleflight,
            metrics,
            tasks,
            upstream_timeout: cfg.upstream_timeout,
            max_concurrent_requests: cfg.max_concurrent_requests,
            capacity_limits,
            trust_cf_header: cfg.trust_cf_header,
            trust_xff_header: cfg.trust_xff_header,
            block_browser_hotlink: cfg.block_browser_hotlink,
            require_user_agent_prefix: cfg.require_user_agent_prefix.clone(),
            relay_auth_token: cfg.relay_auth_token.clone(),
            metrics_token: cfg.metrics_token.clone(),
        })
    }

    /// Gracefully drains background SWR/singleflight tasks and checkpoints SQLite WAL.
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
    let max_concurrent = state.max_concurrent_requests.max(16);

    // Custom span strips raw query strings so client `?api_key=` / `?token=` never leaks into debug logs,
    // while attaching `cf_ray` for end-to-end Cloudflare correlation.
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &Request<Body>| {
        let cf_ray = req
            .headers()
            .get("cf-ray")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        info_span!(
            "http_request",
            method = %req.method(),
            path = %req.uri().path(),
            cf_ray = %cf_ray,
        )
    });

    let oauth = state.oauth.clone();
    let metrics_state = state.clone();
    let proxy_sem = Arc::new(Semaphore::new(max_concurrent));

    // Control plane (`/`, `/healthz`, `/metrics`, `/dashboard*`) is NOT gated by the proxy
    // concurrency semaphore so health checks and telemetry remain responsive under load spikes.
    let control_router = Router::new()
        .route("/", get(root_info))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .route("/dashboard", get(crate::web::dashboard_index))
        .route("/dashboard/", get(crate::web::dashboard_index))
        .route("/dashboard/styles.css", get(crate::web::dashboard_css))
        .route(
            "/dashboard/theme-init.js",
            get(crate::web::dashboard_theme_init_js),
        )
        .route("/dashboard/app.js", get(crate::web::dashboard_app_js))
        .route(
            "/dashboard/favicon.svg",
            get(crate::web::dashboard_favicon_svg),
        )
        .route("/dashboard/api/probe", get(crate::web::dashboard_probe))
        .layer(CompressionLayer::new())
        .with_state(state.clone());

    // Data plane (`/3/*`, `/v4/*`, and `/oauth/*`) fast-fails with 503 + Retry-After when saturated
    // rather than queueing slow requests in RAM. CompressionLayer stays scoped away from `/oauth/*`.
    let metadata_router = Router::new()
        .route("/3/{*path}", get(proxy_tmdb))
        .route("/v4/{*path}", get(proxy_tvdb))
        .layer(CompressionLayer::new())
        .with_state(state);

    let data_router =
        metadata_router
            .nest("/oauth", oauth_router(oauth))
            .layer(middleware::from_fn_with_state(
                proxy_sem,
                load_shed_middleware,
            ));

    control_router
        .merge(data_router)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            request_timeout,
        ))
        .layer(middleware::from_fn_with_state(
            metrics_state,
            record_http_status_middleware,
        ))
        .layer(trace_layer)
}

async fn load_shed_middleware(
    State(sem): State<Arc<Semaphore>>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let Ok(_permit) = sem.try_acquire_owned() else {
        return overloaded_response(Limiters::jittered_retry_after(2));
    };
    next.run(req).await
}

async fn record_http_status_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    enum MetricRoute {
        Provider(ProviderKind),
        OAuth,
        Other,
    }
    let route = {
        let p = req.uri().path();
        if p.starts_with("/3/") {
            MetricRoute::Provider(ProviderKind::Tmdb)
        } else if p.starts_with("/v4/") {
            MetricRoute::Provider(ProviderKind::Tvdb)
        } else if p.starts_with("/oauth/") {
            MetricRoute::OAuth
        } else {
            MetricRoute::Other
        }
    };
    match route {
        MetricRoute::Provider(kind) => Metrics::inc(&kind.metrics(&state.metrics).requests_total),
        MetricRoute::OAuth => Metrics::inc(&state.metrics.oauth.requests_total),
        MetricRoute::Other => {}
    }
    let resp = next.run(req).await;
    match route {
        MetricRoute::Provider(kind) => kind
            .metrics(&state.metrics)
            .record_http_status(resp.status().as_u16()),
        MetricRoute::OAuth => state
            .metrics
            .oauth
            .record_http_status(resp.status().as_u16()),
        MetricRoute::Other => {}
    }
    resp
}

async fn root_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    if crate::web::wants_html(&headers, raw_query.as_deref()) {
        return crate::web::render_status_page(&state, &headers).await;
    }
    (
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (header::VARY, HeaderValue::from_static("Accept")),
        ],
        Json(json!({
            "service": "marquee-metadata-relay",
            "version": env!("CARGO_PKG_VERSION"),
            "providers": {
                "tmdb": state.tmdb_upstream.is_some(),
                "tvdb": state.tvdb_upstream.is_some(),
            },
            "oauth_providers": state.oauth.providers_status(),
            "attribution": [
                "This product uses the TMDB API but is not endorsed or certified by TMDB.",
                "TV series metadata and artwork provided by TheTVDB (https://thetvdb.com/)."
            ]
        })),
    )
        .into_response()
}

async fn healthz(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response<Body> {
    let client_ip = extract_client_ip(
        &headers,
        peer.map(|Extension(c)| c.0),
        state.trust_cf_header,
        state.trust_xff_header,
    );
    if !client_ip.is_loopback() && !state.limiters.check_ip_hit(client_ip) {
        return rate_limited_response(Limiters::jittered_retry_after(1));
    }

    let db_ok = state.cache.cached_health_check().await;
    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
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
        .into_response()
}

async fn metrics_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    let client_ip = extract_client_ip(
        &headers,
        peer.map(|Extension(c)| c.0),
        state.trust_cf_header,
        state.trust_xff_header,
    );
    if !state.limiters.check_ip_hit(client_ip) {
        return rate_limited_response(Limiters::jittered_retry_after(1));
    }

    if let Some(ref expected) = state.metrics_token
        && !verify_bearer(&headers, expected)
    {
        return (
            StatusCode::UNAUTHORIZED,
            [
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
        )
            .into_response();
    }

    let l2 = state.cache.cached_l2_stats().await;
    let now = unix_now();
    let (tmdb_inflight, tvdb_inflight, swr_active) = state.limiters.inflight_active();
    let (ip_hit_buckets, ip_miss_buckets, ip_search_buckets) = state.limiters.ip_bucket_counts();
    let (tmdb_daily_quota_used, tmdb_daily_quota_limit) = state.limiters.tmdb_quota().snapshot(now);
    let (tvdb_daily_quota_used, tvdb_daily_quota_limit) = state.limiters.tvdb_quota().snapshot(now);
    let tvdb_jwt_expires_in_secs = match &state.tvdb_upstream {
        Some(client) => client.jwt_expires_in_secs().await,
        None => 0,
    };

    let snap = state.metrics.snapshot(RuntimeGauges {
        l1_entries: state.cache.l1_entry_count(),
        l1_bytes: state.cache.l1_weighted_size(),
        l1_capacity_bytes: state.capacity_limits.l1_max_bytes,
        l2_entries: l2.entries,
        l2_bytes: l2.db_size_bytes,
        l2_capacity_bytes: state.capacity_limits.l2_max_bytes,
        l2_freelist_bytes: l2.freelist_bytes,
        l2_io: state.cache.io_stats_snapshot(),
        tmdb_enabled: state.tmdb_upstream.is_some(),
        tvdb_enabled: state.tvdb_upstream.is_some(),
        tmdb_inflight: tmdb_inflight as u64,
        tvdb_inflight: tvdb_inflight as u64,
        swr_active: swr_active as u64,
        tmdb_inflight_limit: state.capacity_limits.tmdb_inflight_limit,
        tvdb_inflight_limit: state.capacity_limits.tvdb_inflight_limit,
        swr_inflight_limit: state.capacity_limits.swr_inflight_limit,
        http_inflight_limit: state.capacity_limits.http_inflight_limit,
        tmdb_rps_limit: state.capacity_limits.tmdb_rps_limit,
        tvdb_rps_limit: state.capacity_limits.tvdb_rps_limit,
        singleflight_entries: state.singleflight.inflight_len() as u64,
        pending_touches: state.cache.pending_touches_len() as u64,
        ip_hit_buckets: ip_hit_buckets as u64,
        ip_miss_buckets: ip_miss_buckets as u64,
        ip_search_buckets: ip_search_buckets as u64,
        tmdb_circuit_open: state.limiters.tmdb_circuit().is_open(),
        tvdb_circuit_open: state.limiters.tvdb_circuit().is_open(),
        tmdb_cooldown_active: state.limiters.tmdb_circuit().is_in_cooldown(),
        tvdb_cooldown_active: state.limiters.tvdb_circuit().is_in_cooldown(),
        tmdb_daily_quota_used,
        tmdb_daily_quota_limit,
        tvdb_daily_quota_used,
        tvdb_daily_quota_limit,
        tvdb_jwt_expires_in_secs,
        oauth_active_sessions: state.oauth.active_sessions(),
        oauth_inflight: state.oauth.inflight_active(),
        oauth_inflight_limit: state.oauth.inflight_limit(),
    });

    if wants_prometheus(&headers, raw_query.as_deref()) {
        return (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            snap.to_prometheus_text(),
        )
            .into_response();
    }

    (
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(snap),
    )
        .into_response()
}

fn wants_prometheus(headers: &HeaderMap, raw_query: Option<&str>) -> bool {
    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            if k == "format"
                && (v.eq_ignore_ascii_case("prometheus") || v.eq_ignore_ascii_case("prom"))
            {
                return true;
            }
        }
    }
    if let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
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

    let client_ip = extract_client_ip(
        &headers,
        peer.map(|Extension(c)| c.0),
        state.trust_cf_header,
        state.trust_xff_header,
    );
    if !state.limiters.check_ip_hit(client_ip) {
        Metrics::inc(&pm.rate_limited_hit);
        return rate_limited_response(Limiters::jittered_retry_after(1));
    }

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
            &format!(
                "{} relay is not configured on this instance",
                provider.label()
            ),
        );
    }

    if state.block_browser_hotlink
        && (headers.contains_key(header::ORIGIN) || headers.contains_key(header::REFERER))
    {
        Metrics::inc(&pm.rejected_forbidden);
        return json_error(StatusCode::FORBIDDEN, "Browser hotlinking is not permitted");
    }

    if let Some(ref prefix) = state.require_user_agent_prefix {
        let valid_ua = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ua| ua.starts_with(prefix.as_str()));
        if !valid_ua {
            Metrics::inc(&pm.rejected_forbidden);
            return json_error(StatusCode::FORBIDDEN, "Missing or invalid User-Agent");
        }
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

    let req_started = Instant::now();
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
            state
                .metrics
                .record_route_outcome(canonical.route_family, CacheOutcome::Hit);
            let rem_fresh = hit.entry.remaining_fresh_secs(now);
            let resp = build_cached_response(
                &hit.entry,
                &canonical,
                label,
                false,
                false,
                is_private,
                Some(rem_fresh),
                &headers,
                pm,
            )
            .await;
            pm.record_http_duration(CacheOutcome::Hit, req_started.elapsed());
            return resp;
        }

        // Stale-while-revalidate: serve stale immediately, trigger one bounded background refresh.
        Metrics::inc(&pm.hits_stale);
        state
            .metrics
            .record_route_outcome(canonical.route_family, CacheOutcome::Stale);
        spawn_background_revalidate(state.clone(), provider, canonical.clone());
        let resp = build_cached_response(
            &hit.entry, &canonical, "STALE", true, false, is_private, None, &headers, pm,
        )
        .await;
        pm.record_http_duration(CacheOutcome::Stale, req_started.elapsed());
        return resp;
    }

    // Cache miss — enforce stricter per-IP search/discover or miss rate limit.
    if canonical.route_family.is_high_cardinality() && !state.limiters.check_ip_search(client_ip) {
        Metrics::inc(&pm.rate_limited_search);
        return rate_limited_response(Limiters::jittered_retry_after(2));
    }
    if !state.limiters.check_ip_miss(client_ip) {
        Metrics::inc(&pm.rate_limited_miss);
        return rate_limited_response(Limiters::jittered_retry_after(2));
    }

    Metrics::inc(&pm.misses);
    state
        .metrics
        .record_route_outcome(canonical.route_family, CacheOutcome::Miss);

    let state_for_work = state.clone();
    let canonical_for_work = canonical.clone();
    let (result, coalesced) = state
        .singleflight
        .work(&canonical.cache_key, move || async move {
            fetch_and_store(&state_for_work, provider, &canonical_for_work, false).await
        })
        .await;

    if coalesced {
        Metrics::inc(&pm.singleflight_coalesced);
    }

    let resp = match result {
        Ok(entry) => {
            let label = if coalesced { "COALESCED" } else { "MISS" };
            build_cached_response(
                &entry, &canonical, label, false, false, is_private, None, &headers, pm,
            )
            .await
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
                let resp = build_cached_response(
                    &fallback,
                    &canonical,
                    "STALE-IF-ERROR",
                    false,
                    true,
                    is_private,
                    None,
                    &headers,
                    pm,
                )
                .await;
                pm.record_http_duration(CacheOutcome::Miss, req_started.elapsed());
                return resp;
            }

            match fetch_err {
                FetchError::Overloaded => {
                    Metrics::inc(&pm.shed_overloaded);
                    overloaded_response(Limiters::jittered_retry_after(2))
                }
                FetchError::CircuitOpen(retry_after) => {
                    Metrics::inc(&pm.circuit_open_rejections);
                    overloaded_response(retry_after)
                }
                FetchError::QuotaExceeded(retry_after) => {
                    Metrics::inc(&pm.quota_exceeded_rejections);
                    overloaded_response(retry_after)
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
    };
    pm.record_http_duration(CacheOutcome::Miss, req_started.elapsed());
    resp
}

fn spawn_background_revalidate(
    state: AppState,
    provider: ProviderKind,
    canonical: CanonicalRequest,
) {
    if state.singleflight.is_inflight(&canonical.cache_key) {
        return;
    }
    // Non-mutating pre-check so spawning an SWR task does not consume the half-open probe slot
    // before `fetch_and_store` actually acquires permits and calls upstream.
    if provider.circuit(&state.limiters).is_blocked() {
        provider
            .metrics(&state.metrics)
            .record_swr_refresh(SwrRefreshResult::Deferred);
        return;
    }
    let Some(swr_permit) = state.limiters.try_acquire_swr() else {
        provider
            .metrics(&state.metrics)
            .record_swr_refresh(SwrRefreshResult::SkippedCap);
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
                fetch_and_store(&state_inner, provider, &canonical_inner, true).await
            })
            .await;
        let pm = provider.metrics(&state.metrics);
        match res {
            Ok(_) => {
                pm.record_swr_refresh(SwrRefreshResult::Ok);
                debug!(
                    provider = provider.label(),
                    cache_key = %canonical.cache_key,
                    "Background SWR refresh succeeded"
                );
            }
            Err(
                FetchError::Overloaded | FetchError::CircuitOpen(_) | FetchError::QuotaExceeded(_),
            ) => {
                pm.record_swr_refresh(SwrRefreshResult::Deferred);
                debug!(
                    provider = provider.label(),
                    cache_key = %canonical.cache_key,
                    "Background SWR refresh deferred due to upstream backlog or circuit"
                );
            }
            Err(FetchError::Upstream(e)) => {
                pm.record_swr_refresh(SwrRefreshResult::Error);
                warn!(
                    provider = provider.label(),
                    error = %e,
                    cache_key = %canonical.cache_key,
                    "Background SWR refresh failed"
                );
            }
        }
    });
}

async fn fetch_and_store(
    state: &AppState,
    provider: ProviderKind,
    canonical: &CanonicalRequest,
    is_swr: bool,
) -> Result<Arc<CachedEntry>, FetchError> {
    let pm = provider.metrics(&state.metrics);
    let circuit = provider.circuit(&state.limiters);

    if let Err(retry_secs) = circuit.check_blocked() {
        return Err(FetchError::CircuitOpen(retry_secs));
    }

    let _permit = match (provider, is_swr) {
        (ProviderKind::Tmdb, false) => state.limiters.acquire_tmdb_upstream().await,
        (ProviderKind::Tvdb, false) => state.limiters.acquire_tvdb_upstream().await,
        (ProviderKind::Tmdb, true) => state.limiters.acquire_tmdb_upstream_swr().await,
        (ProviderKind::Tvdb, true) => state.limiters.acquire_tvdb_upstream_swr().await,
    }
    .ok_or(FetchError::Overloaded)?;

    // Claim any half-open probe slot atomically with an RAII guard right before calling upstream.
    // If daily quota rejects or this task is dropped/cancelled, the guard releases the slot immediately.
    let circuit_permit = circuit.try_enter().map_err(FetchError::CircuitOpen)?;

    let quota = provider.quota(&state.limiters);
    if let Err(retry_secs) = quota.try_consume(unix_now()) {
        warn!(
            provider = provider.label(),
            daily_limit = quota.limit(),
            "Daily upstream quota exhausted; serving stale fallback or 503"
        );
        return Err(FetchError::QuotaExceeded(retry_secs));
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
        Ok(r) => {
            circuit_permit.record_success();
            r
        }
        Err(e) => {
            let kind = classify_upstream_error(&e);
            pm.record_upstream_error(kind);
            if should_trip_circuit(kind) {
                if circuit_permit.record_failure() {
                    warn!(
                        provider = provider.label(),
                        "Provider circuit breaker tripped open after consecutive upstream failures"
                    );
                }
            } else {
                circuit_permit.record_neutral();
            }
            return Err(FetchError::Upstream(e.to_string()));
        }
    };

    let now = unix_now();
    let effective_policy = if upstream_resp.status_code == 200 {
        let selected = select_effective_policy_async(
            provider,
            canonical.upstream_path.clone(),
            canonical.policy,
            upstream_resp.body.clone(),
            now,
        )
        .await;
        if selected == CachePolicy::IMMUTABLE_7D && canonical.policy != CachePolicy::IMMUTABLE_7D {
            Metrics::inc(&pm.immutable_7d_promotions);
        }
        selected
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
        CachedEntry::from_plain_json_async(
            upstream_resp.status_code,
            upstream_resp.body,
            now,
            fresh_ttl,
            swr_ttl,
        )
        .await
        .map_err(|e| FetchError::Upstream(e.to_string()))?,
    );

    // Never persist negative 404 entries to SQLite L2 so random-ID scans cannot evict real 200 rows.
    let persist_l2 = effective_policy.persist_l2 && upstream_resp.status_code == 200;
    state
        .cache
        .put_background(canonical.cache_key.clone(), entry.clone(), persist_l2)
        .await;
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
async fn build_cached_response(
    entry: &Arc<CachedEntry>,
    canonical: &CanonicalRequest,
    cache_status: &'static str,
    is_stale: bool,
    is_stale_if_error: bool,
    is_private: bool,
    remaining_fresh_secs: Option<u64>,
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
        remaining_fresh_secs,
    );
    let vary_val = if is_private {
        HeaderValue::from_static("Accept-Encoding, Authorization")
    } else {
        HeaderValue::from_static("Accept-Encoding")
    };

    let etag = (entry.status_code == 200).then(|| entry.etag());
    if let Some(tag) = etag
        && if_none_match_matches(req_headers, tag)
    {
        Metrics::inc(&pm.not_modified_304);
        pm.record_response_not_modified();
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
        match CachedEntry::decompress_body_async(entry).await {
            Ok(b) => (b, false),
            Err(e) => {
                warn!(error = %e, "Failed to decompress cached JSON payload");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Cache decode error");
            }
        }
    };

    pm.record_response_payload(already_gzipped, body.len() as u64);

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
    if let Some(tag) = etag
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

/// Checks whether the request accepts gzip encoding per RFC 9110 (including `*`, while
/// honoring explicit `gzip;q=0` or `*;q=0` exclusions).
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut explicit_gzip: Option<bool> = None;
    let mut wildcard_allowed: Option<bool> = None;

    for raw in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(val) = raw.to_str() else {
            continue;
        };
        for item in val.split(',') {
            let mut parts = item.split(';');
            let encoding = parts.next().unwrap_or("").trim();
            let mut q_zero = false;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && v.trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
                {
                    q_zero = true;
                }
            }
            if encoding.eq_ignore_ascii_case("gzip") || encoding.eq_ignore_ascii_case("x-gzip") {
                explicit_gzip = Some(!q_zero);
            } else if encoding == "*" {
                wildcard_allowed = Some(!q_zero);
            }
        }
    }

    explicit_gzip.or(wildcard_allowed).unwrap_or(false)
}

fn json_error(status: StatusCode, message: &str) -> Response<Body> {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(json!({
            "status_code": status.as_u16(),
            "status_message": message,
        })),
    )
        .into_response()
}

pub(crate) async fn probe_live_request(
    state: &AppState,
    is_tvdb: bool,
    canonical: &CanonicalRequest,
) -> Result<(Arc<CachedEntry>, &'static str), (StatusCode, String)> {
    let provider = if is_tvdb {
        ProviderKind::Tvdb
    } else {
        ProviderKind::Tmdb
    };
    let now = unix_now();
    if let Some(hit) = state
        .cache
        .get(&canonical.cache_key, now, canonical.policy.persist_l2)
        .await
    {
        let label = match (hit.tier, hit.is_stale) {
            (CacheTier::L1, false) => "HIT-L1",
            (CacheTier::L2, false) => "HIT-L2",
            (_, true) => "STALE",
        };
        return Ok((hit.entry, label));
    }

    let state_for_work = state.clone();
    let canonical_for_work = canonical.clone();
    let (result, coalesced) = state
        .singleflight
        .work(&canonical.cache_key, move || async move {
            fetch_and_store(&state_for_work, provider, &canonical_for_work, false).await
        })
        .await;

    match result {
        Ok(entry) => Ok((entry, if coalesced { "COALESCED" } else { "MISS" })),
        Err(fetch_err) => {
            if canonical.policy.persist_l2
                && let Some(fallback) = state.cache.get_stale_fallback(&canonical.cache_key).await
            {
                return Ok((fallback, "STALE-IF-ERROR"));
            }
            match fetch_err {
                FetchError::Overloaded => Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Upstream queue busy; retry shortly".to_string(),
                )),
                FetchError::CircuitOpen(s) => Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Provider circuit tripped (retry after {s}s)"),
                )),
                FetchError::QuotaExceeded(s) => Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Daily upstream quota exceeded (retry after {s}s)"),
                )),
                FetchError::Upstream(err) => Err((StatusCode::BAD_GATEWAY, err)),
            }
        }
    }
}

pub(crate) fn rate_limited_response(retry_after_secs: u64) -> Response<Body> {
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

pub(crate) fn verify_bearer(headers: &HeaderMap, expected: &SecretString) -> bool {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let bytes = raw.as_bytes();
    if bytes.len() <= 7 || !bytes[..7].eq_ignore_ascii_case(b"bearer ") {
        return false;
    }
    let token = raw[7..].trim();
    // Constant-time comparison on fixed-length SHA-256 digests avoids leaking token length.
    let actual_digest = Sha256::digest(token.as_bytes());
    let expected_digest = Sha256::digest(expected.expose_secret().as_bytes());
    constant_time_eq(&actual_digest, &expected_digest)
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

async fn select_effective_policy_async(
    provider: ProviderKind,
    upstream_path: String,
    base: CachePolicy,
    body: Bytes,
    now_unix: i64,
) -> CachePolicy {
    if body.len() < JSON_POLICY_OFFLOAD_THRESHOLD_BYTES {
        return select_effective_policy(provider, &upstream_path, base, &body, now_unix);
    }
    tokio::task::spawn_blocking(move || {
        select_effective_policy(provider, &upstream_path, base, &body, now_unix)
    })
    .await
    .unwrap_or(base)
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
            if upstream_path
                .strip_prefix("/movie/")
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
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
            } else if upstream_path
                .strip_prefix("/tv/")
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_accept_encoding_gzip_with_q_values_and_wildcard() {
        let mut h = HeaderMap::new();
        assert!(!accepts_gzip(&h));

        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip"),
        );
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

        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("*"));
        assert!(accepts_gzip(&h));

        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("*;q=0"));
        assert!(!accepts_gzip(&h));

        // Explicit gzip;q=0 overrides wildcard *.
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0, *"),
        );
        assert!(!accepts_gzip(&h));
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
    fn verify_bearer_is_case_insensitive_on_scheme() {
        let expected = SecretString::from("my-secret-token");
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("BEARER my-secret-token"),
        );
        assert!(verify_bearer(&h, &expected));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert!(!verify_bearer(&h, &expected));
    }

    #[test]
    fn promotes_old_movies_and_ended_shows_to_immutable_7d_policy() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);

        let now = parse_iso_date_unix("2026-12-21").unwrap();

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
        let tvdb_eps_ended = br#"{"data":{"series":{"status":{"name":"Ended"}},"episodes":[]}}"#;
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
