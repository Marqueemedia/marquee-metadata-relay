use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::allowlist::RouteFamily;
use crate::cache::CacheIoStatsSnapshot;

/// Fixed Prometheus upstream latency histogram upper bounds (milliseconds).
pub const LATENCY_BUCKETS_MS: [u64; 8] = [50, 100, 250, 500, 1000, 2500, 5000, 10000];

/// Fixed Prometheus inbound HTTP request latency histogram upper bounds (milliseconds).
pub const HTTP_DURATION_BUCKETS_MS: [u64; 10] = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum UpstreamErrorKind {
    Timeout = 0,
    Connect = 1,
    Http5xx = 2,
    Http4xx = 3,
    InvalidJson = 4,
    TooLarge = 5,
    Auth = 6,
    Other = 7,
}

impl UpstreamErrorKind {
    pub const COUNT: usize = 8;
    pub const ALL: [(Self, &'static str); Self::COUNT] = [
        (Self::Timeout, "timeout"),
        (Self::Connect, "connect"),
        (Self::Http5xx, "http_5xx"),
        (Self::Http4xx, "http_4xx"),
        (Self::InvalidJson, "invalid_json"),
        (Self::TooLarge, "too_large"),
        (Self::Auth, "auth"),
        (Self::Other, "other"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum CacheOutcome {
    Hit = 0,
    Stale = 1,
    Miss = 2,
}

impl CacheOutcome {
    pub const COUNT: usize = 3;
    pub const ALL: [(Self, &'static str); Self::COUNT] = [
        (Self::Hit, "hit"),
        (Self::Stale, "stale"),
        (Self::Miss, "miss"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum HttpStatusBucket {
    Ok2xx = 0,
    NotModified304 = 1,
    BadRequest400 = 2,
    Unauthorized401 = 3,
    Forbidden403 = 4,
    NotFound404 = 5,
    MethodNotAllowed405 = 6,
    TooManyRequests429 = 7,
    BadGateway502 = 8,
    ServiceUnavailable503 = 9,
    GatewayTimeout504 = 10,
    Other5xx = 11,
}

impl HttpStatusBucket {
    pub const COUNT: usize = 12;
    pub const ALL: [(Self, &'static str); Self::COUNT] = [
        (Self::Ok2xx, "2xx"),
        (Self::NotModified304, "304"),
        (Self::BadRequest400, "400"),
        (Self::Unauthorized401, "401"),
        (Self::Forbidden403, "403"),
        (Self::NotFound404, "404"),
        (Self::MethodNotAllowed405, "405"),
        (Self::TooManyRequests429, "429"),
        (Self::BadGateway502, "502"),
        (Self::ServiceUnavailable503, "503"),
        (Self::GatewayTimeout504, "504"),
        (Self::Other5xx, "5xx"),
    ];

    pub fn from_status_code(code: u16) -> Option<Self> {
        match code {
            200..=299 => Some(Self::Ok2xx),
            304 => Some(Self::NotModified304),
            400 => Some(Self::BadRequest400),
            401 => Some(Self::Unauthorized401),
            403 => Some(Self::Forbidden403),
            404 => Some(Self::NotFound404),
            405 => Some(Self::MethodNotAllowed405),
            429 => Some(Self::TooManyRequests429),
            502 => Some(Self::BadGateway502),
            503 => Some(Self::ServiceUnavailable503),
            504 => Some(Self::GatewayTimeout504),
            500..=599 => Some(Self::Other5xx),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum SwrRefreshResult {
    Ok = 0,
    Error = 1,
    Deferred = 2,
    SkippedCap = 3,
}

impl SwrRefreshResult {
    pub const COUNT: usize = 4;
    pub const ALL: [(Self, &'static str); Self::COUNT] = [
        (Self::Ok, "ok"),
        (Self::Error, "error"),
        (Self::Deferred, "deferred"),
        (Self::SkippedCap, "skipped_cap"),
    ];
}

#[derive(Default)]
struct HttpDurationHistogram {
    sum_ms: AtomicU64,
    count: AtomicU64,
    buckets: [AtomicU64; 10],
}

impl HttpDurationHistogram {
    fn record(&self, elapsed: Duration) {
        let ms = elapsed.as_millis() as u64;
        self.sum_ms.fetch_add(ms, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        for (idx, &bound) in HTTP_DURATION_BUCKETS_MS.iter().enumerate() {
            if ms <= bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> HttpDurationSnapshot {
        let mut buckets = [0u64; 10];
        for (i, b) in self.buckets.iter().enumerate() {
            buckets[i] = b.load(Ordering::Relaxed);
        }
        HttpDurationSnapshot {
            sum_ms: self.sum_ms.load(Ordering::Relaxed),
            count: self.count.load(Ordering::Relaxed),
            buckets,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct HttpDurationSnapshot {
    pub sum_ms: u64,
    pub count: u64,
    pub buckets: [u64; 10],
}

#[derive(Default)]
pub struct ProviderMetrics {
    pub requests_total: AtomicU64,
    pub hits_l1: AtomicU64,
    pub hits_l2: AtomicU64,
    pub hits_stale: AtomicU64,
    pub hits_stale_if_error: AtomicU64,
    pub not_modified_304: AtomicU64,
    pub misses: AtomicU64,
    pub singleflight_coalesced: AtomicU64,
    pub immutable_7d_promotions: AtomicU64,
    pub upstream_requests: AtomicU64,
    pub upstream_errors: AtomicU64,
    upstream_errors_by_kind: [AtomicU64; UpstreamErrorKind::COUNT],
    pub upstream_404: AtomicU64,
    pub upstream_429: AtomicU64,
    pub upstream_bytes_total: AtomicU64,
    pub upstream_latency_ms_total: AtomicU64,
    pub upstream_latency_samples: AtomicU64,
    pub upstream_latency_buckets: [AtomicU64; 8],
    pub response_bytes_gzip: AtomicU64,
    pub response_bytes_plain: AtomicU64,
    pub response_encoding_gzip: AtomicU64,
    pub response_encoding_plain: AtomicU64,
    pub response_encoding_not_modified: AtomicU64,
    http_responses: [AtomicU64; HttpStatusBucket::COUNT],
    http_duration: [HttpDurationHistogram; CacheOutcome::COUNT],
    swr_refreshes: [AtomicU64; SwrRefreshResult::COUNT],
    pub invalidator_runs_ok: AtomicU64,
    pub invalidator_runs_error: AtomicU64,
    pub invalidator_last_success_ts: AtomicI64,
    pub shed_overloaded: AtomicU64,
    pub circuit_open_rejections: AtomicU64,
    pub quota_exceeded_rejections: AtomicU64,
    pub rate_limited_hit: AtomicU64,
    pub rate_limited_miss: AtomicU64,
    pub rate_limited_search: AtomicU64,
    pub rejected_not_found: AtomicU64,
    pub rejected_bad_request: AtomicU64,
    pub rejected_unauthorized: AtomicU64,
    pub rejected_forbidden: AtomicU64,
    pub rejected_unavailable: AtomicU64,
}

impl ProviderMetrics {
    pub fn record_latency(&self, elapsed: Duration) {
        let ms = elapsed.as_millis() as u64;
        self.upstream_latency_ms_total
            .fetch_add(ms, Ordering::Relaxed);
        self.upstream_latency_samples
            .fetch_add(1, Ordering::Relaxed);
        for (idx, &bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if ms <= bound {
                self.upstream_latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_upstream_bytes(&self, bytes: u64) {
        self.upstream_bytes_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_upstream_error(&self, kind: UpstreamErrorKind) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
        self.upstream_errors_by_kind[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_http_status(&self, status_code: u16) {
        if let Some(bucket) = HttpStatusBucket::from_status_code(status_code) {
            self.http_responses[bucket as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_http_duration(&self, outcome: CacheOutcome, elapsed: Duration) {
        self.http_duration[outcome as usize].record(elapsed);
    }

    pub fn record_response_payload(&self, is_gzip: bool, byte_len: u64) {
        if is_gzip {
            self.response_encoding_gzip.fetch_add(1, Ordering::Relaxed);
            self.response_bytes_gzip
                .fetch_add(byte_len, Ordering::Relaxed);
        } else {
            self.response_encoding_plain.fetch_add(1, Ordering::Relaxed);
            self.response_bytes_plain
                .fetch_add(byte_len, Ordering::Relaxed);
        }
    }

    pub fn record_response_not_modified(&self) {
        self.response_encoding_not_modified
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_swr_refresh(&self, result: SwrRefreshResult) {
        self.swr_refreshes[result as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_invalidator_ok(&self, now_unix: i64) {
        self.invalidator_runs_ok.fetch_add(1, Ordering::Relaxed);
        self.invalidator_last_success_ts
            .store(now_unix, Ordering::Relaxed);
    }

    pub fn record_invalidator_error(&self) {
        self.invalidator_runs_error.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ProviderMetricsSnapshot {
        let hits_l1 = self.hits_l1.load(Ordering::Relaxed);
        let hits_l2 = self.hits_l2.load(Ordering::Relaxed);
        let hits_stale = self.hits_stale.load(Ordering::Relaxed);
        let hits_stale_if_error = self.hits_stale_if_error.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let cache_lookups = hits_l1 + hits_l2 + hits_stale + misses;
        let hit_ratio = if cache_lookups == 0 {
            0.0
        } else {
            (hits_l1 + hits_l2 + hits_stale) as f64 / cache_lookups as f64
        };
        let latency_total = self.upstream_latency_ms_total.load(Ordering::Relaxed);
        let latency_samples = self.upstream_latency_samples.load(Ordering::Relaxed);
        let upstream_latency_avg_ms = if latency_samples == 0 {
            0.0
        } else {
            latency_total as f64 / latency_samples as f64
        };
        let mut buckets = [0u64; 8];
        for (i, b) in self.upstream_latency_buckets.iter().enumerate() {
            buckets[i] = b.load(Ordering::Relaxed);
        }
        let mut errors_by_kind = [0u64; UpstreamErrorKind::COUNT];
        for (i, e) in self.upstream_errors_by_kind.iter().enumerate() {
            errors_by_kind[i] = e.load(Ordering::Relaxed);
        }
        let mut http_responses = [0u64; HttpStatusBucket::COUNT];
        for (i, r) in self.http_responses.iter().enumerate() {
            http_responses[i] = r.load(Ordering::Relaxed);
        }
        let http_duration = [
            self.http_duration[0].snapshot(),
            self.http_duration[1].snapshot(),
            self.http_duration[2].snapshot(),
        ];
        let mut swr_refreshes = [0u64; SwrRefreshResult::COUNT];
        for (i, s) in self.swr_refreshes.iter().enumerate() {
            swr_refreshes[i] = s.load(Ordering::Relaxed);
        }

        ProviderMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            hits_l1,
            hits_l2,
            hits_stale,
            hits_stale_if_error,
            not_modified_304: self.not_modified_304.load(Ordering::Relaxed),
            misses,
            hit_ratio,
            singleflight_coalesced: self.singleflight_coalesced.load(Ordering::Relaxed),
            immutable_7d_promotions: self.immutable_7d_promotions.load(Ordering::Relaxed),
            upstream_requests: self.upstream_requests.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            upstream_errors_by_kind: errors_by_kind,
            upstream_404: self.upstream_404.load(Ordering::Relaxed),
            upstream_429: self.upstream_429.load(Ordering::Relaxed),
            upstream_bytes_total: self.upstream_bytes_total.load(Ordering::Relaxed),
            upstream_latency_ms_total: latency_total,
            upstream_latency_samples: latency_samples,
            upstream_latency_avg_ms,
            upstream_latency_buckets: buckets,
            response_bytes_gzip: self.response_bytes_gzip.load(Ordering::Relaxed),
            response_bytes_plain: self.response_bytes_plain.load(Ordering::Relaxed),
            response_encoding_gzip: self.response_encoding_gzip.load(Ordering::Relaxed),
            response_encoding_plain: self.response_encoding_plain.load(Ordering::Relaxed),
            response_encoding_not_modified: self
                .response_encoding_not_modified
                .load(Ordering::Relaxed),
            http_responses,
            http_duration,
            swr_refreshes,
            invalidator_runs_ok: self.invalidator_runs_ok.load(Ordering::Relaxed),
            invalidator_runs_error: self.invalidator_runs_error.load(Ordering::Relaxed),
            invalidator_last_success_ts: self.invalidator_last_success_ts.load(Ordering::Relaxed),
            shed_overloaded: self.shed_overloaded.load(Ordering::Relaxed),
            circuit_open_rejections: self.circuit_open_rejections.load(Ordering::Relaxed),
            quota_exceeded_rejections: self.quota_exceeded_rejections.load(Ordering::Relaxed),
            rate_limited_hit: self.rate_limited_hit.load(Ordering::Relaxed),
            rate_limited_miss: self.rate_limited_miss.load(Ordering::Relaxed),
            rate_limited_search: self.rate_limited_search.load(Ordering::Relaxed),
            rejected_not_found: self.rejected_not_found.load(Ordering::Relaxed),
            rejected_bad_request: self.rejected_bad_request.load(Ordering::Relaxed),
            rejected_unauthorized: self.rejected_unauthorized.load(Ordering::Relaxed),
            rejected_forbidden: self.rejected_forbidden.load(Ordering::Relaxed),
            rejected_unavailable: self.rejected_unavailable.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
pub struct OAuthMetrics {
    pub requests_total: AtomicU64,
    http_responses: [AtomicU64; HttpStatusBucket::COUNT],
    pub upstream_errors_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub sessions_started_total: AtomicU64,
    pub sessions_authorized_total: AtomicU64,
}

impl OAuthMetrics {
    pub fn record_http_status(&self, status_code: u16) {
        if let Some(bucket) = HttpStatusBucket::from_status_code(status_code) {
            self.http_responses[bucket as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> OAuthMetricsSnapshot {
        let mut http_responses = [0u64; HttpStatusBucket::COUNT];
        for (i, r) in self.http_responses.iter().enumerate() {
            http_responses[i] = r.load(Ordering::Relaxed);
        }
        OAuthMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            http_responses,
            upstream_errors_total: self.upstream_errors_total.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited_total.load(Ordering::Relaxed),
            sessions_started_total: self.sessions_started_total.load(Ordering::Relaxed),
            sessions_authorized_total: self.sessions_authorized_total.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct OAuthMetricsSnapshot {
    pub requests_total: u64,
    #[serde(skip_serializing)]
    pub http_responses: [u64; HttpStatusBucket::COUNT],
    pub upstream_errors_total: u64,
    pub rate_limited_total: u64,
    pub sessions_started_total: u64,
    pub sessions_authorized_total: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeGauges {
    pub l1_entries: u64,
    pub l1_bytes: u64,
    pub l1_capacity_bytes: u64,
    pub l2_entries: u64,
    pub l2_bytes: u64,
    pub l2_capacity_bytes: u64,
    pub l2_freelist_bytes: u64,
    pub l2_io: CacheIoStatsSnapshot,
    pub tmdb_enabled: bool,
    pub tvdb_enabled: bool,
    pub tmdb_inflight: u64,
    pub tvdb_inflight: u64,
    pub swr_active: u64,
    pub tmdb_inflight_limit: u64,
    pub tvdb_inflight_limit: u64,
    pub swr_inflight_limit: u64,
    pub http_inflight_limit: u64,
    pub tmdb_rps_limit: u64,
    pub tvdb_rps_limit: u64,
    pub singleflight_entries: u64,
    pub pending_touches: u64,
    pub ip_hit_buckets: u64,
    pub ip_miss_buckets: u64,
    pub ip_search_buckets: u64,
    pub tmdb_circuit_open: bool,
    pub tvdb_circuit_open: bool,
    pub tmdb_cooldown_active: bool,
    pub tvdb_cooldown_active: bool,
    pub tmdb_daily_quota_used: u64,
    pub tmdb_daily_quota_limit: u64,
    pub tvdb_daily_quota_used: u64,
    pub tvdb_daily_quota_limit: u64,
    pub tvdb_jwt_expires_in_secs: u64,
    pub oauth_active_sessions: u64,
    pub oauth_inflight: u64,
    pub oauth_inflight_limit: u64,
}

pub struct Metrics {
    started_at: Instant,
    pub tmdb: ProviderMetrics,
    pub tvdb: ProviderMetrics,
    pub oauth: OAuthMetrics,
    route_requests: [[AtomicU64; CacheOutcome::COUNT]; RouteFamily::COUNT],
    pub tvdb_logins_total: AtomicU64,
    pub tvdb_login_errors: AtomicU64,
    pub tvdb_401_refreshes: AtomicU64,
    pub tvdb_updates_invalidated: AtomicU64,
    pub tmdb_changes_invalidated: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            tmdb: ProviderMetrics::default(),
            tvdb: ProviderMetrics::default(),
            oauth: OAuthMetrics::default(),
            route_requests: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            tvdb_logins_total: AtomicU64::new(0),
            tvdb_login_errors: AtomicU64::new(0),
            tvdb_401_refreshes: AtomicU64::new(0),
            tvdb_updates_invalidated: AtomicU64::new(0),
            tmdb_changes_invalidated: AtomicU64::new(0),
        }
    }

    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_route_outcome(&self, route: RouteFamily, outcome: CacheOutcome) {
        self.route_requests[route as usize][outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self, gauges: RuntimeGauges) -> MetricsSnapshot {
        let tmdb = self.tmdb.snapshot();
        let tvdb = self.tvdb.snapshot();
        let oauth = self.oauth.snapshot();

        let hits_l1 = tmdb.hits_l1 + tvdb.hits_l1;
        let hits_l2 = tmdb.hits_l2 + tvdb.hits_l2;
        let hits_stale = tmdb.hits_stale + tvdb.hits_stale;
        let hits_stale_if_error = tmdb.hits_stale_if_error + tvdb.hits_stale_if_error;
        let misses = tmdb.misses + tvdb.misses;
        let cache_lookups = hits_l1 + hits_l2 + hits_stale + misses;
        let hit_ratio = if cache_lookups == 0 {
            0.0
        } else {
            (hits_l1 + hits_l2 + hits_stale) as f64 / cache_lookups as f64
        };

        let mut route_requests = [[0u64; CacheOutcome::COUNT]; RouteFamily::COUNT];
        for (i, row) in self.route_requests.iter().enumerate() {
            for (j, cell) in row.iter().enumerate() {
                route_requests[i][j] = cell.load(Ordering::Relaxed);
            }
        }

        let (process_rss_bytes, process_open_fds) = read_process_stats();

        MetricsSnapshot {
            uptime_secs: self.started_at.elapsed().as_secs(),
            requests_total: tmdb.requests_total + tvdb.requests_total,
            hits_l1,
            hits_l2,
            hits_stale,
            hits_stale_if_error,
            not_modified_304: tmdb.not_modified_304 + tvdb.not_modified_304,
            misses,
            hit_ratio,
            singleflight_coalesced: tmdb.singleflight_coalesced + tvdb.singleflight_coalesced,
            immutable_7d_promotions: tmdb.immutable_7d_promotions + tvdb.immutable_7d_promotions,
            upstream_requests: tmdb.upstream_requests + tvdb.upstream_requests,
            upstream_errors: tmdb.upstream_errors + tvdb.upstream_errors,
            upstream_404: tmdb.upstream_404 + tvdb.upstream_404,
            upstream_429: tmdb.upstream_429 + tvdb.upstream_429,
            upstream_bytes_total: tmdb.upstream_bytes_total + tvdb.upstream_bytes_total,
            response_bytes_total: tmdb.response_bytes_gzip
                + tmdb.response_bytes_plain
                + tvdb.response_bytes_gzip
                + tvdb.response_bytes_plain,
            shed_overloaded: tmdb.shed_overloaded + tvdb.shed_overloaded,
            circuit_open_rejections: tmdb.circuit_open_rejections + tvdb.circuit_open_rejections,
            quota_exceeded_rejections: tmdb.quota_exceeded_rejections
                + tvdb.quota_exceeded_rejections,
            rate_limited_hit: tmdb.rate_limited_hit + tvdb.rate_limited_hit,
            rate_limited_miss: tmdb.rate_limited_miss + tvdb.rate_limited_miss,
            rate_limited_search: tmdb.rate_limited_search + tvdb.rate_limited_search,
            rejected_not_found: tmdb.rejected_not_found + tvdb.rejected_not_found,
            rejected_bad_request: tmdb.rejected_bad_request + tvdb.rejected_bad_request,
            rejected_unauthorized: tmdb.rejected_unauthorized + tvdb.rejected_unauthorized,
            rejected_forbidden: tmdb.rejected_forbidden + tvdb.rejected_forbidden,
            rejected_unavailable: tmdb.rejected_unavailable + tvdb.rejected_unavailable,
            tvdb_logins_total: self.tvdb_logins_total.load(Ordering::Relaxed),
            tvdb_login_errors: self.tvdb_login_errors.load(Ordering::Relaxed),
            tvdb_401_refreshes: self.tvdb_401_refreshes.load(Ordering::Relaxed),
            tvdb_updates_invalidated: self.tvdb_updates_invalidated.load(Ordering::Relaxed),
            tmdb_changes_invalidated: self.tmdb_changes_invalidated.load(Ordering::Relaxed),
            providers: ProvidersMetricsSnapshot { tmdb, tvdb },
            oauth,
            oauth_active_sessions: gauges.oauth_active_sessions,
            oauth_inflight: gauges.oauth_inflight,
            oauth_inflight_limit: gauges.oauth_inflight_limit,
            route_requests,
            l1_entries: gauges.l1_entries,
            l1_bytes: gauges.l1_bytes,
            l1_capacity_bytes: gauges.l1_capacity_bytes,
            l2_entries: gauges.l2_entries,
            l2_bytes: gauges.l2_bytes,
            l2_capacity_bytes: gauges.l2_capacity_bytes,
            l2_freelist_bytes: gauges.l2_freelist_bytes,
            l2_evicted_expired: gauges.l2_io.evicted_expired,
            l2_evicted_lru: gauges.l2_io.evicted_lru,
            l2_prune_ok: gauges.l2_io.prune_ok,
            l2_prune_errors: gauges.l2_io.prune_errors,
            l2_last_prune_ts: gauges.l2_io.last_prune_ts,
            l2_read_errors: gauges.l2_io.read_errors,
            l2_write_errors: gauges.l2_io.write_errors,
            l2_touch_flush_errors: gauges.l2_io.touch_flush_errors,
            l2_touches_flushed: gauges.l2_io.touches_flushed,
            tmdb_enabled: gauges.tmdb_enabled,
            tvdb_enabled: gauges.tvdb_enabled,
            tmdb_inflight: gauges.tmdb_inflight,
            tvdb_inflight: gauges.tvdb_inflight,
            swr_active: gauges.swr_active,
            tmdb_inflight_limit: gauges.tmdb_inflight_limit,
            tvdb_inflight_limit: gauges.tvdb_inflight_limit,
            swr_inflight_limit: gauges.swr_inflight_limit,
            http_inflight_limit: gauges.http_inflight_limit,
            tmdb_rps_limit: gauges.tmdb_rps_limit,
            tvdb_rps_limit: gauges.tvdb_rps_limit,
            singleflight_entries: gauges.singleflight_entries,
            pending_touches: gauges.pending_touches,
            ip_hit_buckets: gauges.ip_hit_buckets,
            ip_miss_buckets: gauges.ip_miss_buckets,
            ip_search_buckets: gauges.ip_search_buckets,
            tmdb_circuit_open: gauges.tmdb_circuit_open,
            tvdb_circuit_open: gauges.tvdb_circuit_open,
            tmdb_cooldown_active: gauges.tmdb_cooldown_active,
            tvdb_cooldown_active: gauges.tvdb_cooldown_active,
            tmdb_daily_quota_used: gauges.tmdb_daily_quota_used,
            tmdb_daily_quota_limit: gauges.tmdb_daily_quota_limit,
            tvdb_daily_quota_used: gauges.tvdb_daily_quota_used,
            tvdb_daily_quota_limit: gauges.tvdb_daily_quota_limit,
            tvdb_jwt_expires_in_secs: gauges.tvdb_jwt_expires_in_secs,
            process_rss_bytes,
            process_open_fds,
        }
    }
}

/// Reads Linux `/proc/self/status` (`VmRSS`) and `/proc/self/fd` count without extra dependencies.
fn read_process_stats() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let rss_bytes = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|contents| {
                contents.lines().find_map(|line| {
                    let rest = line.strip_prefix("VmRSS:")?;
                    let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                    Some(kb.saturating_mul(1024))
                })
            })
            .unwrap_or(0);
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .ok()
            .map(|rd| rd.count() as u64)
            .unwrap_or(0);
        (rss_bytes, open_fds)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

#[derive(Debug, Serialize)]
pub struct ProviderMetricsSnapshot {
    pub requests_total: u64,
    pub hits_l1: u64,
    pub hits_l2: u64,
    pub hits_stale: u64,
    pub hits_stale_if_error: u64,
    pub not_modified_304: u64,
    pub misses: u64,
    pub hit_ratio: f64,
    pub singleflight_coalesced: u64,
    pub immutable_7d_promotions: u64,
    pub upstream_requests: u64,
    pub upstream_errors: u64,
    #[serde(skip_serializing)]
    pub upstream_errors_by_kind: [u64; UpstreamErrorKind::COUNT],
    pub upstream_404: u64,
    pub upstream_429: u64,
    pub upstream_bytes_total: u64,
    pub upstream_latency_ms_total: u64,
    pub upstream_latency_samples: u64,
    pub upstream_latency_avg_ms: f64,
    #[serde(skip_serializing)]
    pub upstream_latency_buckets: [u64; 8],
    pub response_bytes_gzip: u64,
    pub response_bytes_plain: u64,
    pub response_encoding_gzip: u64,
    pub response_encoding_plain: u64,
    pub response_encoding_not_modified: u64,
    #[serde(skip_serializing)]
    pub http_responses: [u64; HttpStatusBucket::COUNT],
    #[serde(skip_serializing)]
    pub http_duration: [HttpDurationSnapshot; CacheOutcome::COUNT],
    #[serde(skip_serializing)]
    pub swr_refreshes: [u64; SwrRefreshResult::COUNT],
    pub invalidator_runs_ok: u64,
    pub invalidator_runs_error: u64,
    pub invalidator_last_success_ts: i64,
    pub shed_overloaded: u64,
    pub circuit_open_rejections: u64,
    pub quota_exceeded_rejections: u64,
    pub rate_limited_hit: u64,
    pub rate_limited_miss: u64,
    pub rate_limited_search: u64,
    pub rejected_not_found: u64,
    pub rejected_bad_request: u64,
    pub rejected_unauthorized: u64,
    pub rejected_forbidden: u64,
    pub rejected_unavailable: u64,
}

#[derive(Debug, Serialize)]
pub struct ProvidersMetricsSnapshot {
    pub tmdb: ProviderMetricsSnapshot,
    pub tvdb: ProviderMetricsSnapshot,
}

#[derive(Debug, Serialize)]
pub struct MetricsSnapshot {
    pub uptime_secs: u64,
    pub requests_total: u64,
    pub hits_l1: u64,
    pub hits_l2: u64,
    pub hits_stale: u64,
    pub hits_stale_if_error: u64,
    pub not_modified_304: u64,
    pub misses: u64,
    pub hit_ratio: f64,
    pub singleflight_coalesced: u64,
    pub immutable_7d_promotions: u64,
    pub upstream_requests: u64,
    pub upstream_errors: u64,
    pub upstream_404: u64,
    pub upstream_429: u64,
    pub upstream_bytes_total: u64,
    pub response_bytes_total: u64,
    pub shed_overloaded: u64,
    pub circuit_open_rejections: u64,
    pub quota_exceeded_rejections: u64,
    pub rate_limited_hit: u64,
    pub rate_limited_miss: u64,
    pub rate_limited_search: u64,
    pub rejected_not_found: u64,
    pub rejected_bad_request: u64,
    pub rejected_unauthorized: u64,
    pub rejected_forbidden: u64,
    pub rejected_unavailable: u64,
    pub tvdb_logins_total: u64,
    pub tvdb_login_errors: u64,
    pub tvdb_401_refreshes: u64,
    pub tvdb_updates_invalidated: u64,
    pub tmdb_changes_invalidated: u64,
    pub providers: ProvidersMetricsSnapshot,
    pub oauth: OAuthMetricsSnapshot,
    pub oauth_active_sessions: u64,
    pub oauth_inflight: u64,
    pub oauth_inflight_limit: u64,
    #[serde(skip_serializing)]
    pub route_requests: [[u64; CacheOutcome::COUNT]; RouteFamily::COUNT],
    pub l1_entries: u64,
    pub l1_bytes: u64,
    pub l1_capacity_bytes: u64,
    pub l2_entries: u64,
    pub l2_bytes: u64,
    pub l2_capacity_bytes: u64,
    pub l2_freelist_bytes: u64,
    pub l2_evicted_expired: u64,
    pub l2_evicted_lru: u64,
    pub l2_prune_ok: u64,
    pub l2_prune_errors: u64,
    pub l2_last_prune_ts: i64,
    pub l2_read_errors: u64,
    pub l2_write_errors: u64,
    pub l2_touch_flush_errors: u64,
    pub l2_touches_flushed: u64,
    pub tmdb_enabled: bool,
    pub tvdb_enabled: bool,
    pub tmdb_inflight: u64,
    pub tvdb_inflight: u64,
    pub swr_active: u64,
    pub tmdb_inflight_limit: u64,
    pub tvdb_inflight_limit: u64,
    pub swr_inflight_limit: u64,
    pub http_inflight_limit: u64,
    pub tmdb_rps_limit: u64,
    pub tvdb_rps_limit: u64,
    pub singleflight_entries: u64,
    pub pending_touches: u64,
    pub ip_hit_buckets: u64,
    pub ip_miss_buckets: u64,
    pub ip_search_buckets: u64,
    pub tmdb_circuit_open: bool,
    pub tvdb_circuit_open: bool,
    pub tmdb_cooldown_active: bool,
    pub tvdb_cooldown_active: bool,
    pub tmdb_daily_quota_used: u64,
    pub tmdb_daily_quota_limit: u64,
    pub tvdb_daily_quota_used: u64,
    pub tvdb_daily_quota_limit: u64,
    pub tvdb_jwt_expires_in_secs: u64,
    pub process_rss_bytes: u64,
    pub process_open_fds: u64,
}

impl MetricsSnapshot {
    /// Renders metrics in Prometheus text exposition format (0.0.4).
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(12_288);

        let _ = writeln!(
            out,
            "# HELP marquee_relay_build_info Build version metadata for marquee-metadata-relay."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_build_info gauge");
        let _ = writeln!(
            out,
            "marquee_relay_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_uptime_seconds Relay process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_uptime_seconds gauge");
        let _ = writeln!(out, "marquee_relay_uptime_seconds {}", self.uptime_secs);

        let _ = writeln!(
            out,
            "# HELP marquee_relay_process_resident_memory_bytes Process resident set size (RSS) in bytes."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_process_resident_memory_bytes gauge"
        );
        let _ = writeln!(
            out,
            "marquee_relay_process_resident_memory_bytes {}",
            self.process_rss_bytes
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_process_open_fds Number of open file descriptors."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_process_open_fds gauge");
        let _ = writeln!(
            out,
            "marquee_relay_process_open_fds {}",
            self.process_open_fds
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_provider_enabled Whether an upstream provider is configured (1=enabled, 0=disabled)."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_provider_enabled gauge");
        let _ = writeln!(
            out,
            "marquee_relay_provider_enabled{{provider=\"tmdb\"}} {}",
            u8::from(self.tmdb_enabled)
        );
        let _ = writeln!(
            out,
            "marquee_relay_provider_enabled{{provider=\"tvdb\"}} {}",
            u8::from(self.tvdb_enabled)
        );

        let providers = [
            ("tmdb", &self.providers.tmdb),
            ("tvdb", &self.providers.tvdb),
        ];

        let _ = writeln!(
            out,
            "# HELP marquee_relay_requests_total Total incoming metadata requests."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_requests_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_requests_total{{provider=\"{name}\"}} {}",
                p.requests_total
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_http_responses_total Inbound HTTP responses grouped by status code."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_http_responses_total counter");
        for (name, p) in providers {
            for (bucket, label) in HttpStatusBucket::ALL {
                let _ = writeln!(
                    out,
                    "marquee_relay_http_responses_total{{provider=\"{name}\",status=\"{label}\"}} {}",
                    p.http_responses[bucket as usize]
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_http_request_duration_ms End-to-end relay HTTP response latency in milliseconds."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_http_request_duration_ms histogram"
        );
        for (name, p) in providers {
            for (outcome, label) in CacheOutcome::ALL {
                let h = p.http_duration[outcome as usize];
                for (idx, &bound) in HTTP_DURATION_BUCKETS_MS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "marquee_relay_http_request_duration_ms_bucket{{provider=\"{name}\",cache_result=\"{label}\",le=\"{bound}\"}} {}",
                        h.buckets[idx]
                    );
                }
                let _ = writeln!(
                    out,
                    "marquee_relay_http_request_duration_ms_bucket{{provider=\"{name}\",cache_result=\"{label}\",le=\"+Inf\"}} {}",
                    h.count
                );
                let _ = writeln!(
                    out,
                    "marquee_relay_http_request_duration_ms_sum{{provider=\"{name}\",cache_result=\"{label}\"}} {}",
                    h.sum_ms
                );
                let _ = writeln!(
                    out,
                    "marquee_relay_http_request_duration_ms_count{{provider=\"{name}\",cache_result=\"{label}\"}} {}",
                    h.count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_response_bytes_total Outbound response payload bytes sent to clients/CDN."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_response_bytes_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_response_bytes_total{{provider=\"{name}\",encoding=\"gzip\"}} {}",
                p.response_bytes_gzip
            );
            let _ = writeln!(
                out,
                "marquee_relay_response_bytes_total{{provider=\"{name}\",encoding=\"plain\"}} {}",
                p.response_bytes_plain
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_response_encoding_total Outbound cached responses by wire encoding."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_response_encoding_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_response_encoding_total{{provider=\"{name}\",encoding=\"gzip\"}} {}",
                p.response_encoding_gzip
            );
            let _ = writeln!(
                out,
                "marquee_relay_response_encoding_total{{provider=\"{name}\",encoding=\"plain\"}} {}",
                p.response_encoding_plain
            );
            let _ = writeln!(
                out,
                "marquee_relay_response_encoding_total{{provider=\"{name}\",encoding=\"not_modified\"}} {}",
                p.response_encoding_not_modified
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_cache_events_total Cache lookup outcomes."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_cache_events_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"hit_l1\"}} {}",
                p.hits_l1
            );
            let _ = writeln!(
                out,
                "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"hit_l2\"}} {}",
                p.hits_l2
            );
            let _ = writeln!(
                out,
                "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"stale\"}} {}",
                p.hits_stale
            );
            let _ = writeln!(
                out,
                "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"stale_if_error\"}} {}",
                p.hits_stale_if_error
            );
            let _ = writeln!(
                out,
                "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"miss\"}} {}",
                p.misses
            );
            let _ = writeln!(
                out,
                "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"coalesced\"}} {}",
                p.singleflight_coalesced
            );
            let _ = writeln!(
                out,
                "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"not_modified_304\"}} {}",
                p.not_modified_304
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_route_requests_total Cache outcomes broken down by route family."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_route_requests_total counter");
        for route in RouteFamily::ALL {
            let provider = route.provider();
            let route_label = route.as_str();
            let row = self.route_requests[route as usize];
            for (outcome, out_label) in CacheOutcome::ALL {
                let _ = writeln!(
                    out,
                    "marquee_relay_route_requests_total{{provider=\"{provider}\",route=\"{route_label}\",outcome=\"{out_label}\"}} {}",
                    row[outcome as usize]
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_immutable_7d_promotions_total Responses promoted to 7-day immutable catalog TTL."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_immutable_7d_promotions_total counter"
        );
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_immutable_7d_promotions_total{{provider=\"{name}\"}} {}",
                p.immutable_7d_promotions
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_swr_refreshes_total Background stale-while-revalidate refresh outcomes."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_swr_refreshes_total counter");
        for (name, p) in providers {
            for (res, label) in SwrRefreshResult::ALL {
                let _ = writeln!(
                    out,
                    "marquee_relay_swr_refreshes_total{{provider=\"{name}\",result=\"{label}\"}} {}",
                    p.swr_refreshes[res as usize]
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_requests_total Upstream provider fetches."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_requests_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_upstream_requests_total{{provider=\"{name}\"}} {}",
                p.upstream_requests
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_bytes_total Uncompressed response bytes fetched from upstream providers."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_bytes_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_upstream_bytes_total{{provider=\"{name}\"}} {}",
                p.upstream_bytes_total
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_errors_total Failed upstream fetches."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_errors_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_upstream_errors_total{{provider=\"{name}\"}} {}",
                p.upstream_errors
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_errors_by_kind_total Failed upstream fetches classified by error kind."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_upstream_errors_by_kind_total counter"
        );
        for (name, p) in providers {
            for (kind, label) in UpstreamErrorKind::ALL {
                let _ = writeln!(
                    out,
                    "marquee_relay_upstream_errors_by_kind_total{{provider=\"{name}\",kind=\"{label}\"}} {}",
                    p.upstream_errors_by_kind[kind as usize]
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_status_total Upstream 404 and 429 responses."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_status_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_upstream_status_total{{provider=\"{name}\",status=\"404\"}} {}",
                p.upstream_404
            );
            let _ = writeln!(
                out,
                "marquee_relay_upstream_status_total{{provider=\"{name}\",status=\"429\"}} {}",
                p.upstream_429
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_latency_ms Upstream fetch latency histogram in milliseconds."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_latency_ms histogram");
        for (name, p) in providers {
            for (idx, &bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "marquee_relay_upstream_latency_ms_bucket{{provider=\"{name}\",le=\"{bound}\"}} {}",
                    p.upstream_latency_buckets[idx]
                );
            }
            let _ = writeln!(
                out,
                "marquee_relay_upstream_latency_ms_bucket{{provider=\"{name}\",le=\"+Inf\"}} {}",
                p.upstream_latency_samples
            );
            let _ = writeln!(
                out,
                "marquee_relay_upstream_latency_ms_sum{{provider=\"{name}\"}} {}",
                p.upstream_latency_ms_total
            );
            let _ = writeln!(
                out,
                "marquee_relay_upstream_latency_ms_count{{provider=\"{name}\"}} {}",
                p.upstream_latency_samples
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_latency_avg_ms Lifetime average upstream latency in milliseconds."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_latency_avg_ms gauge");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_upstream_latency_avg_ms{{provider=\"{name}\"}} {:.2}",
                p.upstream_latency_avg_ms
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_rps_limit Configured upstream rate limit in requests per second."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_rps_limit gauge");
        let _ = writeln!(
            out,
            "marquee_relay_upstream_rps_limit{{provider=\"tmdb\"}} {}",
            self.tmdb_rps_limit
        );
        let _ = writeln!(
            out,
            "marquee_relay_upstream_rps_limit{{provider=\"tvdb\"}} {}",
            self.tvdb_rps_limit
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_shed_overloaded_total Requests shed with 503 due to upstream backlog."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_shed_overloaded_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_shed_overloaded_total{{provider=\"{name}\"}} {}",
                p.shed_overloaded
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_circuit_open_rejections_total Requests short-circuited due to open provider circuit or 429 cooldown."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_circuit_open_rejections_total counter"
        );
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_circuit_open_rejections_total{{provider=\"{name}\"}} {}",
                p.circuit_open_rejections
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_circuit_open Whether the provider circuit breaker is currently open (1=open, 0=closed)."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_circuit_open gauge");
        let _ = writeln!(
            out,
            "marquee_relay_circuit_open{{provider=\"tmdb\"}} {}",
            u8::from(self.tmdb_circuit_open)
        );
        let _ = writeln!(
            out,
            "marquee_relay_circuit_open{{provider=\"tvdb\"}} {}",
            u8::from(self.tvdb_circuit_open)
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_provider_cooldown_active Whether the provider is in shared 429 cooldown (1=active, 0=inactive)."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_provider_cooldown_active gauge");
        let _ = writeln!(
            out,
            "marquee_relay_provider_cooldown_active{{provider=\"tmdb\"}} {}",
            u8::from(self.tmdb_cooldown_active)
        );
        let _ = writeln!(
            out,
            "marquee_relay_provider_cooldown_active{{provider=\"tvdb\"}} {}",
            u8::from(self.tvdb_cooldown_active)
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_daily_quota_used Upstream requests consumed in the current UTC day."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_daily_quota_used gauge");
        let _ = writeln!(
            out,
            "marquee_relay_upstream_daily_quota_used{{provider=\"tmdb\"}} {}",
            self.tmdb_daily_quota_used
        );
        let _ = writeln!(
            out,
            "marquee_relay_upstream_daily_quota_used{{provider=\"tvdb\"}} {}",
            self.tvdb_daily_quota_used
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_upstream_daily_quota_limit Configured UTC daily upstream request budget (0 = unlimited)."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_daily_quota_limit gauge");
        let _ = writeln!(
            out,
            "marquee_relay_upstream_daily_quota_limit{{provider=\"tmdb\"}} {}",
            self.tmdb_daily_quota_limit
        );
        let _ = writeln!(
            out,
            "marquee_relay_upstream_daily_quota_limit{{provider=\"tvdb\"}} {}",
            self.tvdb_daily_quota_limit
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_quota_exceeded_rejections_total Requests shed with 503 due to daily upstream quota exhaustion."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_quota_exceeded_rejections_total counter"
        );
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_quota_exceeded_rejections_total{{provider=\"{name}\"}} {}",
                p.quota_exceeded_rejections
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_rate_limited_total Requests rejected with 429 by per-IP rate limits."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_rate_limited_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_rate_limited_total{{provider=\"{name}\",scope=\"hit\"}} {}",
                p.rate_limited_hit
            );
            let _ = writeln!(
                out,
                "marquee_relay_rate_limited_total{{provider=\"{name}\",scope=\"miss\"}} {}",
                p.rate_limited_miss
            );
            let _ = writeln!(
                out,
                "marquee_relay_rate_limited_total{{provider=\"{name}\",scope=\"search\"}} {}",
                p.rate_limited_search
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_rejected_total Requests rejected before cache lookup."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_rejected_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_rejected_total{{provider=\"{name}\",reason=\"not_found\"}} {}",
                p.rejected_not_found
            );
            let _ = writeln!(
                out,
                "marquee_relay_rejected_total{{provider=\"{name}\",reason=\"bad_request\"}} {}",
                p.rejected_bad_request
            );
            let _ = writeln!(
                out,
                "marquee_relay_rejected_total{{provider=\"{name}\",reason=\"unauthorized\"}} {}",
                p.rejected_unauthorized
            );
            let _ = writeln!(
                out,
                "marquee_relay_rejected_total{{provider=\"{name}\",reason=\"forbidden\"}} {}",
                p.rejected_forbidden
            );
            let _ = writeln!(
                out,
                "marquee_relay_rejected_total{{provider=\"{name}\",reason=\"unavailable\"}} {}",
                p.rejected_unavailable
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_tvdb_auth_events_total TVDB JWT login and refresh counters."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_tvdb_auth_events_total counter");
        let _ = writeln!(
            out,
            "marquee_relay_tvdb_auth_events_total{{event=\"login\"}} {}",
            self.tvdb_logins_total
        );
        let _ = writeln!(
            out,
            "marquee_relay_tvdb_auth_events_total{{event=\"login_error\"}} {}",
            self.tvdb_login_errors
        );
        let _ = writeln!(
            out,
            "marquee_relay_tvdb_auth_events_total{{event=\"refresh_401\"}} {}",
            self.tvdb_401_refreshes
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_tvdb_jwt_expires_in_seconds Remaining seconds until proactive TVDB JWT refresh."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_tvdb_jwt_expires_in_seconds gauge"
        );
        let _ = writeln!(
            out,
            "marquee_relay_tvdb_jwt_expires_in_seconds {}",
            self.tvdb_jwt_expires_in_secs
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_tvdb_updates_invalidated_total Cached TVDB series entries marked stale from /v4/updates."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_tvdb_updates_invalidated_total counter"
        );
        let _ = writeln!(
            out,
            "marquee_relay_tvdb_updates_invalidated_total {}",
            self.tvdb_updates_invalidated
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_tmdb_changes_invalidated_total Cached TMDB movie/TV entries marked stale from /3/*/changes."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_tmdb_changes_invalidated_total counter"
        );
        let _ = writeln!(
            out,
            "marquee_relay_tmdb_changes_invalidated_total {}",
            self.tmdb_changes_invalidated
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_invalidator_runs_total Background invalidator poll executions."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_invalidator_runs_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_invalidator_runs_total{{provider=\"{name}\",result=\"ok\"}} {}",
                p.invalidator_runs_ok
            );
            let _ = writeln!(
                out,
                "marquee_relay_invalidator_runs_total{{provider=\"{name}\",result=\"error\"}} {}",
                p.invalidator_runs_error
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_invalidator_last_success_timestamp_seconds Unix timestamp of last successful invalidator run (0 if never run)."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_invalidator_last_success_timestamp_seconds gauge"
        );
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_invalidator_last_success_timestamp_seconds{{provider=\"{name}\"}} {}",
                p.invalidator_last_success_ts
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_inflight_requests Active in-flight upstream and SWR operations."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_inflight_requests gauge");
        let _ = writeln!(
            out,
            "marquee_relay_inflight_requests{{kind=\"tmdb\"}} {}",
            self.tmdb_inflight
        );
        let _ = writeln!(
            out,
            "marquee_relay_inflight_requests{{kind=\"tvdb\"}} {}",
            self.tvdb_inflight
        );
        let _ = writeln!(
            out,
            "marquee_relay_inflight_requests{{kind=\"swr\"}} {}",
            self.swr_active
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_inflight_limit Configured concurrency limits."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_inflight_limit gauge");
        let _ = writeln!(
            out,
            "marquee_relay_inflight_limit{{kind=\"tmdb\"}} {}",
            self.tmdb_inflight_limit
        );
        let _ = writeln!(
            out,
            "marquee_relay_inflight_limit{{kind=\"tvdb\"}} {}",
            self.tvdb_inflight_limit
        );
        let _ = writeln!(
            out,
            "marquee_relay_inflight_limit{{kind=\"swr\"}} {}",
            self.swr_inflight_limit
        );
        let _ = writeln!(
            out,
            "marquee_relay_inflight_limit{{kind=\"http\"}} {}",
            self.http_inflight_limit
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_singleflight_entries Currently active singleflight keys."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_singleflight_entries gauge");
        let _ = writeln!(
            out,
            "marquee_relay_singleflight_entries {}",
            self.singleflight_entries
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_pending_touches Buffered L2 last_hit_at updates awaiting flush."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_pending_touches gauge");
        let _ = writeln!(
            out,
            "marquee_relay_pending_touches {}",
            self.pending_touches
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_ip_limiter_buckets Active per-IP DashMap buckets."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_ip_limiter_buckets gauge");
        let _ = writeln!(
            out,
            "marquee_relay_ip_limiter_buckets{{scope=\"hit\"}} {}",
            self.ip_hit_buckets
        );
        let _ = writeln!(
            out,
            "marquee_relay_ip_limiter_buckets{{scope=\"miss\"}} {}",
            self.ip_miss_buckets
        );
        let _ = writeln!(
            out,
            "marquee_relay_ip_limiter_buckets{{scope=\"search\"}} {}",
            self.ip_search_buckets
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_cache_entries Number of cached entries per tier."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_cache_entries gauge");
        let _ = writeln!(
            out,
            "marquee_relay_cache_entries{{tier=\"l1\"}} {}",
            self.l1_entries
        );
        let _ = writeln!(
            out,
            "marquee_relay_cache_entries{{tier=\"l2\"}} {}",
            self.l2_entries
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_cache_bytes Cache storage size in bytes per tier."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_cache_bytes gauge");
        let _ = writeln!(
            out,
            "marquee_relay_cache_bytes{{tier=\"l1\"}} {}",
            self.l1_bytes
        );
        let _ = writeln!(
            out,
            "marquee_relay_cache_bytes{{tier=\"l2\"}} {}",
            self.l2_bytes
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_cache_capacity_bytes Configured cache capacity limits in bytes per tier."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_cache_capacity_bytes gauge");
        let _ = writeln!(
            out,
            "marquee_relay_cache_capacity_bytes{{tier=\"l1\"}} {}",
            self.l1_capacity_bytes
        );
        let _ = writeln!(
            out,
            "marquee_relay_cache_capacity_bytes{{tier=\"l2\"}} {}",
            self.l2_capacity_bytes
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_cache_freelist_bytes Reclaimable SQLite L2 freelist bytes."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_cache_freelist_bytes gauge");
        let _ = writeln!(
            out,
            "marquee_relay_cache_freelist_bytes {}",
            self.l2_freelist_bytes
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_l2_evicted_total SQLite L2 rows deleted during pruning."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_l2_evicted_total counter");
        let _ = writeln!(
            out,
            "marquee_relay_l2_evicted_total{{reason=\"expired\"}} {}",
            self.l2_evicted_expired
        );
        let _ = writeln!(
            out,
            "marquee_relay_l2_evicted_total{{reason=\"lru\"}} {}",
            self.l2_evicted_lru
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_l2_prune_runs_total SQLite L2 prune pass executions."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_l2_prune_runs_total counter");
        let _ = writeln!(
            out,
            "marquee_relay_l2_prune_runs_total{{result=\"ok\"}} {}",
            self.l2_prune_ok
        );
        let _ = writeln!(
            out,
            "marquee_relay_l2_prune_runs_total{{result=\"error\"}} {}",
            self.l2_prune_errors
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_l2_last_prune_timestamp_seconds Unix timestamp of last successful L2 prune (0 if never run)."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_l2_last_prune_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "marquee_relay_l2_last_prune_timestamp_seconds {}",
            self.l2_last_prune_ts
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_l2_io_errors_total SQLite L2 I/O errors by operation."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_l2_io_errors_total counter");
        let _ = writeln!(
            out,
            "marquee_relay_l2_io_errors_total{{op=\"read\"}} {}",
            self.l2_read_errors
        );
        let _ = writeln!(
            out,
            "marquee_relay_l2_io_errors_total{{op=\"write\"}} {}",
            self.l2_write_errors
        );
        let _ = writeln!(
            out,
            "marquee_relay_l2_io_errors_total{{op=\"touch_flush\"}} {}",
            self.l2_touch_flush_errors
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_l2_touches_flushed_total Batched last_hit_at updates flushed to SQLite L2."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_l2_touches_flushed_total counter");
        let _ = writeln!(
            out,
            "marquee_relay_l2_touches_flushed_total {}",
            self.l2_touches_flushed
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_requests_total Total incoming OAuth broker requests."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_oauth_requests_total counter");
        let _ = writeln!(
            out,
            "marquee_relay_oauth_requests_total {}",
            self.oauth.requests_total
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_http_responses_total Inbound OAuth HTTP responses grouped by status code."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_oauth_http_responses_total counter"
        );
        for (bucket, label) in HttpStatusBucket::ALL {
            let _ = writeln!(
                out,
                "marquee_relay_oauth_http_responses_total{{status=\"{label}\"}} {}",
                self.oauth.http_responses[bucket as usize]
            );
        }

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_upstream_errors_total Upstream OAuth provider errors."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_oauth_upstream_errors_total counter"
        );
        let _ = writeln!(
            out,
            "marquee_relay_oauth_upstream_errors_total {}",
            self.oauth.upstream_errors_total
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_rate_limited_total OAuth requests rejected with 429 Too Many Requests."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_oauth_rate_limited_total counter");
        let _ = writeln!(
            out,
            "marquee_relay_oauth_rate_limited_total {}",
            self.oauth.rate_limited_total
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_sessions_started_total Short-TTL callback OAuth sessions started."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_oauth_sessions_started_total counter"
        );
        let _ = writeln!(
            out,
            "marquee_relay_oauth_sessions_started_total {}",
            self.oauth.sessions_started_total
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_sessions_authorized_total Short-TTL callback OAuth sessions completed."
        );
        let _ = writeln!(
            out,
            "# TYPE marquee_relay_oauth_sessions_authorized_total counter"
        );
        let _ = writeln!(
            out,
            "marquee_relay_oauth_sessions_authorized_total {}",
            self.oauth.sessions_authorized_total
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_active_sessions Current in-memory pending/completed OAuth sessions."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_oauth_active_sessions gauge");
        let _ = writeln!(
            out,
            "marquee_relay_oauth_active_sessions {}",
            self.oauth_active_sessions
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_inflight_requests Current in-flight upstream OAuth HTTP calls."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_oauth_inflight_requests gauge");
        let _ = writeln!(
            out,
            "marquee_relay_oauth_inflight_requests {}",
            self.oauth_inflight
        );

        let _ = writeln!(
            out,
            "# HELP marquee_relay_oauth_inflight_limit Configured maximum concurrent upstream OAuth HTTP calls."
        );
        let _ = writeln!(out, "# TYPE marquee_relay_oauth_inflight_limit gauge");
        let _ = writeln!(
            out,
            "marquee_relay_oauth_inflight_limit {}",
            self.oauth_inflight_limit
        );

        out
    }
}
