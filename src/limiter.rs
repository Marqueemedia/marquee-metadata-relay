use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed, keyed::DashMapStateStore};
use governor::{Quota, RateLimiter};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;
type KeyedIpLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
const DEFAULT_CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(20);
const SWR_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(500);

struct CircuitState {
    consecutive_failures: u32,
    open_until_ms: i64,
    half_open_probe_in_flight: bool,
    cooldown_until_ms: i64,
    generation: u64,
}

/// RAII handle representing an admitted call through [`ProviderCircuit`].
///
/// If dropped without calling `record_success`, `record_failure`, or `record_neutral`
/// (e.g., quota exhausted, task cancelled, or panicked), any claimed half-open probe slot
/// is released immediately so recovery is never stranded.
pub struct CircuitPermit {
    circuit: Arc<ProviderCircuit>,
    is_probe: bool,
    generation: u64,
    settled: bool,
}

impl CircuitPermit {
    pub fn record_success(mut self) {
        self.settled = true;
        self.circuit.record_success();
    }

    pub fn record_failure(mut self) -> bool {
        self.settled = true;
        let now = self.circuit.now_ms();
        let mut st = self.circuit.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.is_probe {
            st.open_until_ms = st
                .open_until_ms
                .max(now.saturating_add(self.circuit.open_duration_ms));
            st.half_open_probe_in_flight = false;
            st.consecutive_failures = self.circuit.failure_threshold.saturating_sub(1);
            return true;
        }
        if st.generation != self.generation {
            // Stale failure from an in-flight call started before a newer recovery succeeded.
            return false;
        }
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures >= self.circuit.failure_threshold {
            st.open_until_ms = st
                .open_until_ms
                .max(now.saturating_add(self.circuit.open_duration_ms));
            st.half_open_probe_in_flight = false;
            // Keep count at threshold - 1 so a single failed half-open probe immediately re-opens,
            // while any single success resets it to 0 and bumps generation.
            st.consecutive_failures = self.circuit.failure_threshold.saturating_sub(1);
            return true;
        }
        false
    }

    /// Releases any half-open probe slot without counting the outcome as a provider outage
    /// (used for client-induced upstream `4xx`/`429` responses).
    pub fn record_neutral(mut self) {
        self.settled = true;
        if self.is_probe {
            let mut st = self.circuit.state.lock().unwrap_or_else(|p| p.into_inner());
            st.half_open_probe_in_flight = false;
        }
    }
}

impl Drop for CircuitPermit {
    fn drop(&mut self) {
        if !self.settled && self.is_probe {
            let mut st = self.circuit.state.lock().unwrap_or_else(|p| p.into_inner());
            st.half_open_probe_in_flight = false;
        }
    }
}

/// Per-provider circuit breaker & shared upstream `429` cooldown tracker.
pub struct ProviderCircuit {
    epoch: Instant,
    failure_threshold: u32,
    open_duration_ms: i64,
    state: Mutex<CircuitState>,
}

impl ProviderCircuit {
    pub fn new(failure_threshold: u32, open_duration: Duration) -> Self {
        Self {
            epoch: Instant::now(),
            failure_threshold: failure_threshold.max(1),
            open_duration_ms: open_duration.as_millis().min(i64::MAX as u128) as i64,
            state: Mutex::new(CircuitState {
                consecutive_failures: 0,
                open_until_ms: 0,
                half_open_probe_in_flight: false,
                cooldown_until_ms: 0,
                generation: 0,
            }),
        }
    }

    fn now_ms(&self) -> i64 {
        self.epoch.elapsed().as_millis().min(i64::MAX as u128) as i64
    }

    /// Non-mutating check: returns `Ok(())` if a caller would likely be admitted right now,
    /// or `Err(retry_after_secs)` if open, in shared `429` cooldown, or a half-open probe
    /// is currently in flight. Never consumes the half-open probe slot.
    pub fn check_blocked(&self) -> Result<(), u64> {
        let now = self.now_ms();
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let blocked_until = st.open_until_ms.max(st.cooldown_until_ms);
        if now < blocked_until {
            let rem_ms = (blocked_until - now) as u64;
            return Err(rem_ms.div_ceil(1000).clamp(1, 30));
        }
        if st.open_until_ms > 0 && st.half_open_probe_in_flight {
            return Err(1);
        }
        Ok(())
    }

    pub fn is_blocked(&self) -> bool {
        self.check_blocked().is_err()
    }

    /// Atomically checks whether upstream calls are allowed and, if half-open, claims the
    /// single probe slot guarded by the returned [`CircuitPermit`].
    pub fn try_enter(self: &Arc<Self>) -> Result<CircuitPermit, u64> {
        let now = self.now_ms();
        let (is_probe, generation) = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let blocked_until = st.open_until_ms.max(st.cooldown_until_ms);
            if now < blocked_until {
                let rem_ms = (blocked_until - now) as u64;
                return Err(rem_ms.div_ceil(1000).clamp(1, 30));
            }
            if st.open_until_ms > 0 {
                if st.half_open_probe_in_flight {
                    return Err(1);
                }
                st.half_open_probe_in_flight = true;
                (true, st.generation)
            } else {
                (false, st.generation)
            }
        };
        Ok(CircuitPermit {
            circuit: Arc::clone(self),
            is_probe,
            generation,
            settled: false,
        })
    }

    /// Returns `Ok(())` if upstream calls are allowed (and claims the single half-open probe
    /// slot if half-open). Prefer [`Self::try_enter`] for RAII release on cancellation/error.
    pub fn check_allowed(&self) -> Result<(), u64> {
        let now = self.now_ms();
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let blocked_until = st.open_until_ms.max(st.cooldown_until_ms);
        if now < blocked_until {
            let rem_ms = (blocked_until - now) as u64;
            return Err(rem_ms.div_ceil(1000).clamp(1, 30));
        }
        if st.open_until_ms > 0 {
            if st.half_open_probe_in_flight {
                return Err(1);
            }
            st.half_open_probe_in_flight = true;
        }
        Ok(())
    }

    pub fn is_open(&self) -> bool {
        let now = self.now_ms();
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        now < st.open_until_ms
    }

    pub fn is_in_cooldown(&self) -> bool {
        let now = self.now_ms();
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        now < st.cooldown_until_ms
    }

    pub fn record_success(&self) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.consecutive_failures = 0;
        st.open_until_ms = 0;
        st.half_open_probe_in_flight = false;
        st.generation = st.generation.wrapping_add(1);
    }

    /// Records a 5xx/network/timeout failure; opens the circuit once `failure_threshold`
    /// consecutive failures occur. Returns `true` if this failure tripped/re-tripped the circuit.
    pub fn record_failure(&self) -> bool {
        let now = self.now_ms();
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures >= self.failure_threshold {
            st.open_until_ms = st
                .open_until_ms
                .max(now.saturating_add(self.open_duration_ms));
            st.half_open_probe_in_flight = false;
            st.consecutive_failures = self.failure_threshold.saturating_sub(1);
            return true;
        }
        false
    }

    /// Applies a shared cooldown after an upstream `429 Too Many Requests` response so all
    /// concurrent callers pause/fallback instead of hammering a rate-limited provider.
    pub fn record_rate_limit(&self, cooldown: Duration) {
        let until = self
            .now_ms()
            .saturating_add(cooldown.as_millis().min(i64::MAX as u128) as i64);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.cooldown_until_ms = st.cooldown_until_ms.max(until);
    }
}

/// Lock-free per-provider rolling UTC-day upstream request quota budget.
/// When `limit == 0`, quota enforcement is disabled (unlimited).
pub struct DailyQuota {
    limit: u64,
    current_day: AtomicI64,
    used: AtomicU64,
}

impl DailyQuota {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            current_day: AtomicI64::new(-1),
            used: AtomicU64::new(0),
        }
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    fn maybe_rollover(&self, now_unix: i64) {
        let day = now_unix.div_euclid(86_400);
        let prev = self.current_day.load(Ordering::Acquire);
        if day > prev
            && self
                .current_day
                .compare_exchange(prev, day, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.used.store(0, Ordering::Release);
        }
    }

    /// Consumes 1 request from today's UTC budget. Returns `Err(retry_after_secs)` if exhausted.
    pub fn try_consume(&self, now_unix: i64) -> Result<(), u64> {
        if self.limit == 0 {
            return Ok(());
        }
        self.maybe_rollover(now_unix);
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            if cur >= self.limit {
                let next_day_secs = (now_unix.div_euclid(86_400) + 1).saturating_mul(86_400);
                let rem = next_day_secs.saturating_sub(now_unix).max(60) as u64;
                return Err(rem.min(3600));
            }
            match self
                .used
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns `(used_today, limit)` for Grafana / Prometheus telemetry.
    pub fn snapshot(&self, now_unix: i64) -> (u64, u64) {
        let day = now_unix.div_euclid(86_400);
        let used = if self.current_day.load(Ordering::Acquire) == day {
            self.used.load(Ordering::Relaxed)
        } else {
            0
        };
        (used, self.limit)
    }
}

#[derive(Clone)]
pub struct Limiters {
    tmdb_upstream: Arc<DirectLimiter>,
    tvdb_upstream: Arc<DirectLimiter>,
    tmdb_inflight: Arc<Semaphore>,
    tvdb_inflight: Arc<Semaphore>,
    swr_concurrency: Arc<Semaphore>,
    max_inflight_tmdb: usize,
    max_inflight_tvdb: usize,
    max_concurrent_swr: usize,
    upstream_max_wait: Duration,
    tmdb_circuit: Arc<ProviderCircuit>,
    tvdb_circuit: Arc<ProviderCircuit>,
    tmdb_quota: Arc<DailyQuota>,
    tvdb_quota: Arc<DailyQuota>,
    ip_hit: Arc<KeyedIpLimiter>,
    ip_miss: Arc<KeyedIpLimiter>,
    ip_search: Arc<KeyedIpLimiter>,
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
        ip_search_rps: u32,
        ip_search_burst: u32,
        tmdb_daily_quota: u64,
        tvdb_daily_quota: u64,
    ) -> Self {
        let max_inflight_tmdb = max_inflight_tmdb.max(1);
        let max_inflight_tvdb = max_inflight_tvdb.max(1);
        let max_concurrent_swr = max_concurrent_swr.max(1);

        let tmdb_quota_rate =
            Quota::per_second(nz(tmdb_upstream_rps)).allow_burst(nz(tmdb_upstream_burst));
        let tvdb_quota_rate =
            Quota::per_second(nz(tvdb_upstream_rps)).allow_burst(nz(tvdb_upstream_burst));
        let hit_quota = Quota::per_second(nz(ip_hit_rps)).allow_burst(nz(ip_hit_burst));
        let miss_quota = Quota::per_second(nz(ip_miss_rps)).allow_burst(nz(ip_miss_burst));
        let search_quota = Quota::per_second(nz(ip_search_rps)).allow_burst(nz(ip_search_burst));

        Self {
            tmdb_upstream: Arc::new(RateLimiter::direct(tmdb_quota_rate)),
            tvdb_upstream: Arc::new(RateLimiter::direct(tvdb_quota_rate)),
            tmdb_inflight: Arc::new(Semaphore::new(max_inflight_tmdb)),
            tvdb_inflight: Arc::new(Semaphore::new(max_inflight_tvdb)),
            swr_concurrency: Arc::new(Semaphore::new(max_concurrent_swr)),
            max_inflight_tmdb,
            max_inflight_tvdb,
            max_concurrent_swr,
            upstream_max_wait,
            tmdb_circuit: Arc::new(ProviderCircuit::new(
                DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
                DEFAULT_CIRCUIT_OPEN_DURATION,
            )),
            tvdb_circuit: Arc::new(ProviderCircuit::new(
                DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
                DEFAULT_CIRCUIT_OPEN_DURATION,
            )),
            tmdb_quota: Arc::new(DailyQuota::new(tmdb_daily_quota)),
            tvdb_quota: Arc::new(DailyQuota::new(tvdb_daily_quota)),
            ip_hit: Arc::new(RateLimiter::keyed(hit_quota)),
            ip_miss: Arc::new(RateLimiter::keyed(miss_quota)),
            ip_search: Arc::new(RateLimiter::keyed(search_quota)),
        }
    }

    pub fn tmdb_circuit(&self) -> &Arc<ProviderCircuit> {
        &self.tmdb_circuit
    }

    pub fn tvdb_circuit(&self) -> &Arc<ProviderCircuit> {
        &self.tvdb_circuit
    }

    pub fn tmdb_quota(&self) -> &Arc<DailyQuota> {
        &self.tmdb_quota
    }

    pub fn tvdb_quota(&self) -> &Arc<DailyQuota> {
        &self.tvdb_quota
    }

    pub fn check_ip_hit(&self, ip: IpAddr) -> bool {
        self.ip_hit.check_key(&ip).is_ok()
    }

    pub fn check_ip_miss(&self, ip: IpAddr) -> bool {
        self.ip_miss.check_key(&ip).is_ok()
    }

    pub fn check_ip_search(&self, ip: IpAddr) -> bool {
        self.ip_search.check_key(&ip).is_ok()
    }

    /// Acquires both an in-flight concurrency permit and a global TMDB rate-limiter token,
    /// failing fast if the combined wait exceeds `upstream_max_wait`.
    pub async fn acquire_tmdb_upstream(&self) -> Option<OwnedSemaphorePermit> {
        self.acquire_upstream(
            &self.tmdb_inflight,
            &self.tmdb_upstream,
            self.upstream_max_wait,
        )
        .await
    }

    /// Acquires both an in-flight concurrency permit and a global TVDB rate-limiter token,
    /// failing fast if the combined wait exceeds `upstream_max_wait`.
    pub async fn acquire_tvdb_upstream(&self) -> Option<OwnedSemaphorePermit> {
        self.acquire_upstream(
            &self.tvdb_inflight,
            &self.tvdb_upstream,
            self.upstream_max_wait,
        )
        .await
    }

    /// Lower-priority upstream acquisition for background SWR refreshes: only proceeds when
    /// at least half of provider permits remain free for live cache misses.
    pub async fn acquire_tmdb_upstream_swr(&self) -> Option<OwnedSemaphorePermit> {
        self.acquire_upstream_swr(
            &self.tmdb_inflight,
            self.max_inflight_tmdb,
            &self.tmdb_upstream,
        )
        .await
    }

    /// Lower-priority upstream acquisition for background TVDB SWR refreshes.
    pub async fn acquire_tvdb_upstream_swr(&self) -> Option<OwnedSemaphorePermit> {
        self.acquire_upstream_swr(
            &self.tvdb_inflight,
            self.max_inflight_tvdb,
            &self.tvdb_upstream,
        )
        .await
    }

    /// Paces an in-request TMDB retry or auxiliary call against the global limiter & daily quota.
    pub async fn acquire_tmdb_retry(
        &self,
        now_unix: i64,
        max_wait: Duration,
    ) -> Result<(), &'static str> {
        Self::acquire_retry(&self.tmdb_upstream, &self.tmdb_quota, now_unix, max_wait).await
    }

    /// Paces an in-request TVDB retry or `/login` call against the global limiter & daily quota.
    pub async fn acquire_tvdb_retry(
        &self,
        now_unix: i64,
        max_wait: Duration,
    ) -> Result<(), &'static str> {
        Self::acquire_retry(&self.tvdb_upstream, &self.tvdb_quota, now_unix, max_wait).await
    }

    async fn acquire_retry(
        limiter: &Arc<DirectLimiter>,
        quota: &Arc<DailyQuota>,
        now_unix: i64,
        max_wait: Duration,
    ) -> Result<(), &'static str> {
        if tokio::time::timeout(max_wait, limiter.until_ready())
            .await
            .is_err()
        {
            return Err("rate_limit_timeout");
        }
        quota
            .try_consume(now_unix)
            .map_err(|_| "daily_quota_exceeded")
    }

    async fn acquire_upstream(
        &self,
        sem: &Arc<Semaphore>,
        limiter: &Arc<DirectLimiter>,
        wait: Duration,
    ) -> Option<OwnedSemaphorePermit> {
        tokio::time::timeout(wait, async {
            let permit = Arc::clone(sem).acquire_owned().await.ok()?;
            limiter.until_ready().await;
            Some(permit)
        })
        .await
        .ok()
        .flatten()
    }

    async fn acquire_upstream_swr(
        &self,
        sem: &Arc<Semaphore>,
        max_permits: usize,
        limiter: &Arc<DirectLimiter>,
    ) -> Option<OwnedSemaphorePermit> {
        // Reserve half of upstream concurrency slots (when max_permits > 1) for live misses.
        let reserve = max_permits / 2;
        if sem.available_permits() <= reserve {
            return None;
        }
        let permit = Arc::clone(sem).try_acquire_owned().ok()?;
        let wait = self.upstream_max_wait.min(SWR_ACQUIRE_TIMEOUT);
        tokio::time::timeout(wait, limiter.until_ready())
            .await
            .ok()?;
        Some(permit)
    }

    /// Non-blocking permit for background stale-while-revalidate refreshes so stale waves
    /// cannot starve live cache misses.
    pub fn try_acquire_swr(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.swr_concurrency).try_acquire_owned().ok()
    }

    /// Prune stale per-IP entries and reclaim DashMap capacity to keep memory bounded.
    pub fn retain_recent(&self) {
        self.ip_hit.retain_recent();
        self.ip_hit.shrink_to_fit();
        self.ip_miss.retain_recent();
        self.ip_miss.shrink_to_fit();
        self.ip_search.retain_recent();
        self.ip_search.shrink_to_fit();
    }

    pub fn ip_bucket_counts(&self) -> (usize, usize, usize) {
        (self.ip_hit.len(), self.ip_miss.len(), self.ip_search.len())
    }

    pub fn inflight_active(&self) -> (usize, usize, usize) {
        let tmdb = self
            .max_inflight_tmdb
            .saturating_sub(self.tmdb_inflight.available_permits());
        let tvdb = self
            .max_inflight_tvdb
            .saturating_sub(self.tvdb_inflight.available_permits());
        let swr = self
            .max_concurrent_swr
            .saturating_sub(self.swr_concurrency.available_permits());
        (tmdb, tvdb, swr)
    }

    /// Computes a slightly jittered `Retry-After` seconds value to avoid synchronized retry storms.
    pub fn jittered_retry_after(base_secs: u64) -> u64 {
        let jitter = fastrand::u64(0..=base_secs.min(3));
        base_secs.saturating_add(jitter).max(1)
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
            // Use the rightmost proxy-appended IP so clients cannot spoof the leftmost entry.
            .and_then(|s| s.rsplit(',').next())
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
            HeaderValue::from_static("198.51.100.10, 203.0.113.5"),
        );

        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&h, Some(peer), true, false),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&h, Some(peer), true, true),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );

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
    async fn sheds_upstream_load_and_reserves_capacity_from_swr() {
        let limiters = Limiters::new(
            100,
            100,
            100,
            100,
            2, // max 2 concurrent TMDB requests (reserve 1 for live misses)
            1,
            1,
            Duration::from_millis(60),
            100,
            100,
            100,
            100,
            10,
            10,
            0,
            0,
        );

        // Live acquires 1 of 2 -> available == 1 == reserve -> SWR must yield.
        let _held = limiters.acquire_tmdb_upstream().await.expect("first slot");
        assert!(limiters.acquire_tmdb_upstream_swr().await.is_none());

        // Second live slot still succeeds!
        let _held2 = limiters.acquire_tmdb_upstream().await.expect("second slot");
        assert!(limiters.acquire_tmdb_upstream().await.is_none());

        let _swr = limiters.try_acquire_swr().expect("first swr slot");
        assert!(limiters.try_acquire_swr().is_none());
    }

    #[tokio::test]
    async fn circuit_breaker_opens_on_consecutive_failures_and_respects_cooldown() {
        let cb = ProviderCircuit::new(3, Duration::from_millis(80));
        assert!(cb.check_allowed().is_ok());
        assert!(!cb.record_failure());
        assert!(!cb.record_failure());
        assert!(cb.record_failure());
        assert!(cb.is_open());
        assert!(cb.check_allowed().is_err());

        tokio::time::sleep(Duration::from_millis(90)).await;
        assert!(cb.check_allowed().is_ok());
        // Failed half-open probe re-opens immediately.
        assert!(cb.record_failure());
        assert!(cb.is_open());

        // Success resets cleanly.
        tokio::time::sleep(Duration::from_millis(90)).await;
        cb.record_success();
        assert!(!cb.is_open());
        assert!(!cb.record_failure());

        // Shared 429 cooldown blocks callers.
        cb.record_rate_limit(Duration::from_millis(80));
        assert!(cb.is_in_cooldown());
        assert!(cb.check_allowed().is_err());
    }

    #[tokio::test]
    async fn circuit_breaker_half_open_admits_single_probe() {
        let cb = Arc::new(ProviderCircuit::new(2, Duration::from_millis(50)));
        assert!(!cb.record_failure());
        assert!(cb.record_failure());
        assert!(cb.is_open());

        tokio::time::sleep(Duration::from_millis(65)).await;
        // Non-mutating check_blocked / is_blocked must NOT consume the half-open probe slot.
        assert!(!cb.is_blocked());
        assert!(cb.check_blocked().is_ok());

        // First caller after open duration wins the single half-open probe slot.
        let p1 = cb.try_enter().expect("probe slot");
        // Concurrent second caller is rejected while probe is in flight.
        assert!(cb.is_blocked());
        assert!(cb.try_enter().is_err());

        // Dropping an unsettled permit releases the probe slot immediately.
        drop(p1);
        assert!(!cb.is_blocked());
        let p2 = cb.try_enter().expect("re-acquired probe slot");

        // Neutral outcome (e.g. upstream 4xx/429) releases the probe without tripping the circuit.
        p2.record_neutral();
        assert!(!cb.is_blocked());

        // Capture a pre-recovery permit; stale failure after recovery must not poison the healthy circuit.
        let p3 = cb.try_enter().expect("probe before recovery");
        let stale_gen = p3.generation;
        p3.record_success();
        let stale_permit = CircuitPermit {
            circuit: Arc::clone(&cb),
            is_probe: false,
            generation: stale_gen,
            settled: false,
        };
        assert!(!stale_permit.record_failure());
        assert!(!cb.is_open());
        assert!(!cb.record_failure());
        assert!(!cb.is_open());
    }

    #[test]
    fn daily_quota_enforces_limit_and_resets_on_utc_day_rollover() {
        let q = DailyQuota::new(2);
        let day1 = 1_700_000_000i64;
        assert!(q.try_consume(day1).is_ok());
        assert!(q.try_consume(day1 + 10).is_ok());
        assert!(q.try_consume(day1 + 20).is_err());
        assert_eq!(q.snapshot(day1 + 20), (2, 2));

        // Next UTC day resets budget automatically.
        let day2 = day1 + 86_400;
        assert_eq!(q.snapshot(day2), (0, 2));
        assert!(q.try_consume(day2).is_ok());
        assert_eq!(q.snapshot(day2), (1, 2));

        // Unlimited (0) always allows.
        let unlim = DailyQuota::new(0);
        assert!(unlim.try_consume(day1).is_ok());
        assert_eq!(unlim.snapshot(day1), (0, 0));
    }
}
