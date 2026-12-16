use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::http::HeaderMap;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed, keyed::DashMapStateStore};
use governor::{Quota, RateLimiter};

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;
type KeyedIpLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

#[derive(Clone)]
pub struct Limiters {
    upstream: Arc<DirectLimiter>,
    ip_hit: Arc<KeyedIpLimiter>,
    ip_miss: Arc<KeyedIpLimiter>,
}

impl Limiters {
    pub fn new(
        upstream_rps: u32,
        upstream_burst: u32,
        ip_hit_rps: u32,
        ip_hit_burst: u32,
        ip_miss_rps: u32,
        ip_miss_burst: u32,
    ) -> Self {
        let upstream_quota = Quota::per_second(nz(upstream_rps)).allow_burst(nz(upstream_burst));
        let hit_quota = Quota::per_second(nz(ip_hit_rps)).allow_burst(nz(ip_hit_burst));
        let miss_quota = Quota::per_second(nz(ip_miss_rps)).allow_burst(nz(ip_miss_burst));

        Self {
            upstream: Arc::new(RateLimiter::direct(upstream_quota)),
            ip_hit: Arc::new(RateLimiter::keyed(hit_quota)),
            ip_miss: Arc::new(RateLimiter::keyed(miss_quota)),
        }
    }

    pub fn check_ip_hit(&self, ip: IpAddr) -> bool {
        self.ip_hit.check_key(&ip).is_ok()
    }

    pub fn check_ip_miss(&self, ip: IpAddr) -> bool {
        self.ip_miss.check_key(&ip).is_ok()
    }

    pub async fn wait_upstream(&self) {
        self.upstream.until_ready().await;
    }

    /// Prune stale per-IP entries to keep memory bounded.
    pub fn retain_recent(&self) {
        self.ip_hit.retain_recent();
        self.ip_miss.retain_recent();
    }
}

pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_cf_header: bool,
) -> IpAddr {
    if trust_cf_header {
        if let Some(cf_ip) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return cf_ip;
        }
        if let Some(xff_ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return xff_ip;
        }
    }
    peer_addr
        .map(|a| a.ip())
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
}

fn nz(v: u32) -> NonZeroU32 {
    NonZeroU32::new(v.max(1)).expect("non-zero u32")
}
