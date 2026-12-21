use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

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
    pub upstream_requests: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub upstream_404: AtomicU64,
    pub upstream_429: AtomicU64,
    pub upstream_latency_ms_total: AtomicU64,
    pub upstream_latency_samples: AtomicU64,
    pub shed_overloaded: AtomicU64,
    pub rate_limited_hit: AtomicU64,
    pub rate_limited_miss: AtomicU64,
    pub rejected_not_found: AtomicU64,
    pub rejected_bad_request: AtomicU64,
    pub rejected_unauthorized: AtomicU64,
    pub rejected_unavailable: AtomicU64,
}

impl ProviderMetrics {
    pub fn record_latency(&self, elapsed: Duration) {
        self.upstream_latency_ms_total
            .fetch_add(elapsed.as_millis() as u64, Ordering::Relaxed);
        self.upstream_latency_samples
            .fetch_add(1, Ordering::Relaxed);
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
            upstream_requests: self.upstream_requests.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            upstream_404: self.upstream_404.load(Ordering::Relaxed),
            upstream_429: self.upstream_429.load(Ordering::Relaxed),
            upstream_latency_avg_ms,
            shed_overloaded: self.shed_overloaded.load(Ordering::Relaxed),
            rate_limited_hit: self.rate_limited_hit.load(Ordering::Relaxed),
            rate_limited_miss: self.rate_limited_miss.load(Ordering::Relaxed),
            rejected_not_found: self.rejected_not_found.load(Ordering::Relaxed),
            rejected_bad_request: self.rejected_bad_request.load(Ordering::Relaxed),
            rejected_unauthorized: self.rejected_unauthorized.load(Ordering::Relaxed),
            rejected_unavailable: self.rejected_unavailable.load(Ordering::Relaxed),
        }
    }
}

pub struct Metrics {
    started_at: Instant,
    pub tmdb: ProviderMetrics,
    pub tvdb: ProviderMetrics,
    pub tvdb_logins_total: AtomicU64,
    pub tvdb_login_errors: AtomicU64,
    pub tvdb_401_refreshes: AtomicU64,
    pub tvdb_updates_invalidated: AtomicU64,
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
            tvdb_logins_total: AtomicU64::new(0),
            tvdb_login_errors: AtomicU64::new(0),
            tvdb_401_refreshes: AtomicU64::new(0),
            tvdb_updates_invalidated: AtomicU64::new(0),
        }
    }

    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(
        &self,
        l1_entries: u64,
        l1_bytes: u64,
        l2_entries: u64,
        l2_bytes: u64,
    ) -> MetricsSnapshot {
        let tmdb = self.tmdb.snapshot();
        let tvdb = self.tvdb.snapshot();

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
            upstream_requests: tmdb.upstream_requests + tvdb.upstream_requests,
            upstream_errors: tmdb.upstream_errors + tvdb.upstream_errors,
            upstream_404: tmdb.upstream_404 + tvdb.upstream_404,
            upstream_429: tmdb.upstream_429 + tvdb.upstream_429,
            shed_overloaded: tmdb.shed_overloaded + tvdb.shed_overloaded,
            rate_limited_hit: tmdb.rate_limited_hit + tvdb.rate_limited_hit,
            rate_limited_miss: tmdb.rate_limited_miss + tvdb.rate_limited_miss,
            rejected_not_found: tmdb.rejected_not_found + tvdb.rejected_not_found,
            rejected_bad_request: tmdb.rejected_bad_request + tvdb.rejected_bad_request,
            rejected_unauthorized: tmdb.rejected_unauthorized + tvdb.rejected_unauthorized,
            rejected_unavailable: tmdb.rejected_unavailable + tvdb.rejected_unavailable,
            tvdb_logins_total: self.tvdb_logins_total.load(Ordering::Relaxed),
            tvdb_login_errors: self.tvdb_login_errors.load(Ordering::Relaxed),
            tvdb_401_refreshes: self.tvdb_401_refreshes.load(Ordering::Relaxed),
            tvdb_updates_invalidated: self.tvdb_updates_invalidated.load(Ordering::Relaxed),
            providers: ProvidersMetricsSnapshot { tmdb, tvdb },
            l1_entries,
            l1_bytes,
            l2_entries,
            l2_bytes,
        }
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
    pub upstream_requests: u64,
    pub upstream_errors: u64,
    pub upstream_404: u64,
    pub upstream_429: u64,
    pub upstream_latency_avg_ms: f64,
    pub shed_overloaded: u64,
    pub rate_limited_hit: u64,
    pub rate_limited_miss: u64,
    pub rejected_not_found: u64,
    pub rejected_bad_request: u64,
    pub rejected_unauthorized: u64,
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
    pub upstream_requests: u64,
    pub upstream_errors: u64,
    pub upstream_404: u64,
    pub upstream_429: u64,
    pub shed_overloaded: u64,
    pub rate_limited_hit: u64,
    pub rate_limited_miss: u64,
    pub rejected_not_found: u64,
    pub rejected_bad_request: u64,
    pub rejected_unauthorized: u64,
    pub rejected_unavailable: u64,
    pub tvdb_logins_total: u64,
    pub tvdb_login_errors: u64,
    pub tvdb_401_refreshes: u64,
    pub tvdb_updates_invalidated: u64,
    pub providers: ProvidersMetricsSnapshot,
    pub l1_entries: u64,
    pub l1_bytes: u64,
    pub l2_entries: u64,
    pub l2_bytes: u64,
}

impl MetricsSnapshot {
    /// Renders metrics in Prometheus text exposition format (0.0.4).
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(out, "# HELP marquee_relay_uptime_seconds Relay process uptime in seconds.");
        let _ = writeln!(out, "# TYPE marquee_relay_uptime_seconds gauge");
        let _ = writeln!(out, "marquee_relay_uptime_seconds {}", self.uptime_secs);

        let providers = [("tmdb", &self.providers.tmdb), ("tvdb", &self.providers.tvdb)];

        let _ = writeln!(out, "# HELP marquee_relay_requests_total Total incoming metadata requests.");
        let _ = writeln!(out, "# TYPE marquee_relay_requests_total counter");
        for (name, p) in providers {
            let _ = writeln!(
                out,
                "marquee_relay_requests_total{{provider=\"{name}\"}} {}",
                p.requests_total
            );
        }

        let _ = writeln!(out, "# HELP marquee_relay_cache_events_total Cache lookup outcomes.");
        let _ = writeln!(out, "# TYPE marquee_relay_cache_events_total counter");
        for (name, p) in providers {
            let _ = writeln!(out, "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"hit_l1\"}} {}", p.hits_l1);
            let _ = writeln!(out, "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"hit_l2\"}} {}", p.hits_l2);
            let _ = writeln!(out, "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"stale\"}} {}", p.hits_stale);
            let _ = writeln!(out, "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"stale_if_error\"}} {}", p.hits_stale_if_error);
            let _ = writeln!(out, "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"miss\"}} {}", p.misses);
            let _ = writeln!(out, "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"coalesced\"}} {}", p.singleflight_coalesced);
            let _ = writeln!(out, "marquee_relay_cache_events_total{{provider=\"{name}\",result=\"not_modified_304\"}} {}", p.not_modified_304);
        }

        let _ = writeln!(out, "# HELP marquee_relay_upstream_requests_total Upstream provider fetches.");
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_requests_total counter");
        for (name, p) in providers {
            let _ = writeln!(out, "marquee_relay_upstream_requests_total{{provider=\"{name}\"}} {}", p.upstream_requests);
        }

        let _ = writeln!(out, "# HELP marquee_relay_upstream_errors_total Failed upstream fetches.");
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_errors_total counter");
        for (name, p) in providers {
            let _ = writeln!(out, "marquee_relay_upstream_errors_total{{provider=\"{name}\"}} {}", p.upstream_errors);
        }

        let _ = writeln!(out, "# HELP marquee_relay_upstream_status_total Upstream 404 and 429 responses.");
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_status_total counter");
        for (name, p) in providers {
            let _ = writeln!(out, "marquee_relay_upstream_status_total{{provider=\"{name}\",status=\"404\"}} {}", p.upstream_404);
            let _ = writeln!(out, "marquee_relay_upstream_status_total{{provider=\"{name}\",status=\"429\"}} {}", p.upstream_429);
        }

        let _ = writeln!(out, "# HELP marquee_relay_upstream_latency_avg_ms Average upstream latency in milliseconds.");
        let _ = writeln!(out, "# TYPE marquee_relay_upstream_latency_avg_ms gauge");
        for (name, p) in providers {
            let _ = writeln!(out, "marquee_relay_upstream_latency_avg_ms{{provider=\"{name}\"}} {:.2}", p.upstream_latency_avg_ms);
        }

        let _ = writeln!(out, "# HELP marquee_relay_shed_overloaded_total Requests shed with 503 due to upstream backlog.");
        let _ = writeln!(out, "# TYPE marquee_relay_shed_overloaded_total counter");
        for (name, p) in providers {
            let _ = writeln!(out, "marquee_relay_shed_overloaded_total{{provider=\"{name}\"}} {}", p.shed_overloaded);
        }

        let _ = writeln!(out, "# HELP marquee_relay_tvdb_auth_events_total TVDB JWT login and refresh counters.");
        let _ = writeln!(out, "# TYPE marquee_relay_tvdb_auth_events_total counter");
        let _ = writeln!(out, "marquee_relay_tvdb_auth_events_total{{event=\"login\"}} {}", self.tvdb_logins_total);
        let _ = writeln!(out, "marquee_relay_tvdb_auth_events_total{{event=\"login_error\"}} {}", self.tvdb_login_errors);
        let _ = writeln!(out, "marquee_relay_tvdb_auth_events_total{{event=\"refresh_401\"}} {}", self.tvdb_401_refreshes);

        let _ = writeln!(out, "# HELP marquee_relay_tvdb_updates_invalidated_total Cached TVDB series entries marked stale from /v4/updates.");
        let _ = writeln!(out, "# TYPE marquee_relay_tvdb_updates_invalidated_total counter");
        let _ = writeln!(out, "marquee_relay_tvdb_updates_invalidated_total {}", self.tvdb_updates_invalidated);

        let _ = writeln!(out, "# HELP marquee_relay_cache_entries Number of cached entries per tier.");
        let _ = writeln!(out, "# TYPE marquee_relay_cache_entries gauge");
        let _ = writeln!(out, "marquee_relay_cache_entries{{tier=\"l1\"}} {}", self.l1_entries);
        let _ = writeln!(out, "marquee_relay_cache_entries{{tier=\"l2\"}} {}", self.l2_entries);

        let _ = writeln!(out, "# HELP marquee_relay_cache_bytes Cache storage size in bytes per tier.");
        let _ = writeln!(out, "# TYPE marquee_relay_cache_bytes gauge");
        let _ = writeln!(out, "marquee_relay_cache_bytes{{tier=\"l1\"}} {}", self.l1_bytes);
        let _ = writeln!(out, "marquee_relay_cache_bytes{{tier=\"l2\"}} {}", self.l2_bytes);

        out
    }
}
