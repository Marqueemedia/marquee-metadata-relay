use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

pub struct Metrics {
    started_at: Instant,
    pub requests_total: AtomicU64,
    pub hits_l1: AtomicU64,
    pub hits_l2: AtomicU64,
    pub hits_stale: AtomicU64,
    pub misses: AtomicU64,
    pub singleflight_coalesced: AtomicU64,
    pub upstream_requests: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub rate_limited_hit: AtomicU64,
    pub rate_limited_miss: AtomicU64,
    pub rejected_not_found: AtomicU64,
    pub rejected_bad_request: AtomicU64,
    pub rejected_unauthorized: AtomicU64,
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
            requests_total: AtomicU64::new(0),
            hits_l1: AtomicU64::new(0),
            hits_l2: AtomicU64::new(0),
            hits_stale: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            singleflight_coalesced: AtomicU64::new(0),
            upstream_requests: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            rate_limited_hit: AtomicU64::new(0),
            rate_limited_miss: AtomicU64::new(0),
            rejected_not_found: AtomicU64::new(0),
            rejected_bad_request: AtomicU64::new(0),
            rejected_unauthorized: AtomicU64::new(0),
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
        let hits_l1 = self.hits_l1.load(Ordering::Relaxed);
        let hits_l2 = self.hits_l2.load(Ordering::Relaxed);
        let hits_stale = self.hits_stale.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let cache_lookups = hits_l1 + hits_l2 + hits_stale + misses;
        let hit_ratio = if cache_lookups == 0 {
            0.0
        } else {
            (hits_l1 + hits_l2 + hits_stale) as f64 / cache_lookups as f64
        };

        MetricsSnapshot {
            uptime_secs: self.started_at.elapsed().as_secs(),
            requests_total: self.requests_total.load(Ordering::Relaxed),
            hits_l1,
            hits_l2,
            hits_stale,
            misses,
            hit_ratio,
            singleflight_coalesced: self.singleflight_coalesced.load(Ordering::Relaxed),
            upstream_requests: self.upstream_requests.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            rate_limited_hit: self.rate_limited_hit.load(Ordering::Relaxed),
            rate_limited_miss: self.rate_limited_miss.load(Ordering::Relaxed),
            rejected_not_found: self.rejected_not_found.load(Ordering::Relaxed),
            rejected_bad_request: self.rejected_bad_request.load(Ordering::Relaxed),
            rejected_unauthorized: self.rejected_unauthorized.load(Ordering::Relaxed),
            l1_entries,
            l1_bytes,
            l2_entries,
            l2_bytes,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MetricsSnapshot {
    pub uptime_secs: u64,
    pub requests_total: u64,
    pub hits_l1: u64,
    pub hits_l2: u64,
    pub hits_stale: u64,
    pub misses: u64,
    pub hit_ratio: f64,
    pub singleflight_coalesced: u64,
    pub upstream_requests: u64,
    pub upstream_errors: u64,
    pub rate_limited_hit: u64,
    pub rate_limited_miss: u64,
    pub rejected_not_found: u64,
    pub rejected_bad_request: u64,
    pub rejected_unauthorized: u64,
    pub l1_entries: u64,
    pub l1_bytes: u64,
    pub l2_entries: u64,
    pub l2_bytes: u64,
}
