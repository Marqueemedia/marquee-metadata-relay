use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed, keyed::DashMapStateStore};
use governor::{Quota, RateLimiter};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;
type KeyedIpLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

#[derive(Clone)]
pub struct Limiters {
    tmdb_upstream: Arc<DirectLimiter>,
    tvdb_upstream: Arc<DirectLimiter>,
    tmdb_inflight: Arc<Semaphore>,
    tvdb_inflight: Arc<Semaphore>,
    swr_concurrency: Arc<Semaphore>,
    upstream_max_wait: Duration,
    ip_hit: Arc<KeyedIpLimiter>,
    ip_miss: Arc<KeyedIpLimiter>,
}

impl Limiters {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tmdb_upstream_rps: u32,
        tmdb_upstream_burst: u32,
        tvdb_upstream_rps: u32,
        tvdb_upstream_burst: u32,
        max_inflight_tmdb: usize,
        max_inflight_tvdb: usize,
        max_concurrent_swr: usize,
        upstream_max_wait: Duration,
        ip_hit_rps: u32,
        ip_hit_burst: u32,
        ip_miss_rps: u32,
        ip_miss_burst: u32,
    ) -> Self {
        let tmdb_quota =
            Quota::per_second(nz(tmdb_upstream_rps)).allow_burst(nz(tmdb_upstream_burst));
        let tvdb_quota =
            Quota::per_second(nz(tvdb_upstream_rps)).allow_burst(nz(tvdb_upstream_burst));
        let hit_quota = Quota::per_second(nz(ip_hit_rps)).allow_burst(nz(ip_hit_burst));
        let miss_quota = Quota::per_second(nz(ip_miss_rps)).allow_burst(nz(ip_miss_burst));

        Self {
            tmdb_upstream: Arc::new(RateLimiter::direct(tmdb_quota)),
            tvdb_upstream: Arc::new(RateLimiter::direct(tvdb_quota)),
            tmdb_inflight: Arc::new(Semaphore::new(max_inflight_tmdb.max(1))),
            tvdb_inflight: Arc::new(Semaphore::new(max_inflight_tvdb.max(1))),
            swr_concurrency: Arc::new(Semaphore::new(max_concurrent_swr.max(1))),
            upstream_max_wait,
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

    /// Acquires both an in-flight concurrency permit and a global TMDB rate-limiter token,
    /// failing fast if the combined wait exceeds `upstream_max_wait`.
    pub async fn acquire_tmdb_upstream(&self) -> Option<OwnedSemaphorePermit> {
        self.acquire_upstream(&self.tmdb_inflight, &self.tmdb_upstream)
            .await
    }

    /// Acquires both an in-flight concurrency permit and a global TVDB rate-limiter token,
    /// failing fast if the combined wait exceeds `upstream_max_wait`.
    pub async fn acquire_tvdb_upstream(&self) -> Option<OwnedSemaphorePermit> {
        self.acquire_upstream(&self.tvdb_inflight, &self.tvdb_upstream)
            .await
    }

    async fn acquire_upstream(
        &self,
        sem: &Arc<Semaphore>,
        limiter: &Arc<DirectLimiter>,
    ) -> Option<OwnedSemaphorePermit> {
        tokio::time::timeout(self.upstream_max_wait, async {
            let permit = Arc::clone(sem).acquire_owned().await.ok()?;
            limiter.until_ready().await;
            Some(permit)
        })
        .await
        .ok()
        .flatten()
    }

    /// Non-blocking permit for background stale-while-revalidate refreshes so stale waves
    /// cannot starve live cache misses.
    pub fn try_acquire_swr(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.swr_concurrency).try_acquire_owned().ok()
    }

    /// Prune stale per-IP entries to keep memory bounded.
    pub fn retain_recent(&self) {
        self.ip_hit.retain_recent();
        self.ip_miss.retain_recent();
    }
}

/// Normalizes client IPs for rate limiting:
/// - Unwraps IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4` -> `1.2.3.4`).
/// - Masks IPv6 addresses to `/64` so clients cannot rotate host addresses inside a subnet
///   to bypass rate limits or inflate DashMap memory.
pub fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_cf_header: bool,
    trust_xff_header: bool,
) -> IpAddr {
    if trust_cf_header
        && let Some(cf_ip) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return normalize_client_ip(cf_ip);
    }
    if trust_xff_header
        && let Some(xff_ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return normalize_client_ip(xff_ip);
    }
    let raw = peer_addr
        .map(|a| a.ip())
        .unwrap_or(IpAddr::from([127, 0, 0, 1]));
    normalize_client_ip(raw)
}

fn nz(v: u32) -> NonZeroU32 {
    NonZeroU32::new(v.max(1)).expect("non-zero u32")
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn normalizes_ipv6_to_slash_64_and_unwraps_ipv4_mapped() {
        let a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let b: IpAddr = "2001:db8:abcd:1234:ffff:eeee:dddd:cccc".parse().unwrap();
        assert_eq!(normalize_client_ip(a), normalize_client_ip(b));
        assert_eq!(
            normalize_client_ip(a),
            "2001:db8:abcd:1234::".parse::<IpAddr>().unwrap()
        );

        let mapped: IpAddr = "::ffff:203.0.113.42".parse().unwrap();
        assert_eq!(
            normalize_client_ip(mapped),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn separates_cf_connecting_ip_from_xff_trust() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.10, 10.0.0.1"),
        );

        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        // With trust_cf_header=true and trust_xff_header=false, XFF is ignored.
        assert_eq!(
            extract_client_ip(&h, Some(peer), true, false),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        // With trust_xff_header=true, XFF leftmost IP is used.
        assert_eq!(
            extract_client_ip(&h, Some(peer), true, true),
            "198.51.100.10".parse::<IpAddr>().unwrap()
        );

        // CF-Connecting-IP always wins when trust_cf_header=true.
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("2001:db8:1:2::99"),
        );
        assert_eq!(
            extract_client_ip(&h, Some(peer), true, true),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn sheds_upstream_load_when_concurrency_is_exhausted() {
        let limiters = Limiters::new(
            100,
            100,
            100,
            100,
            1, // max 1 concurrent TMDB request
            1,
            1,
            Duration::from_millis(60),
            100,
            100,
            100,
            100,
        );

        let _held = limiters.acquire_tmdb_upstream().await.expect("first slot");
        assert!(limiters.acquire_tmdb_upstream().await.is_none());

        let _swr = limiters.try_acquire_swr().expect("first swr slot");
        assert!(limiters.try_acquire_swr().is_none());
    }
}
