use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use secrecy::SecretString;

pub const DEFAULT_TMDB_UPSTREAM_URL: &str = "https://api.themoviedb.org/3";
pub const DEFAULT_MAX_UPSTREAM_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

#[derive(Debug, Clone)]
pub struct Config {
    /// Socket address to bind the HTTP server to.
    pub bind_addr: SocketAddr,
    /// Upstream TMDB v3 base URL (overridable for tests).
    pub upstream_base_url: String,
    /// TMDB v4 Read Access Token (Bearer) or v3 API key.
    pub tmdb_api_token: SecretString,
    /// SQLite database path for persistent L2 cache.
    pub cache_db_path: PathBuf,
    /// Maximum L1 in-memory cache size in bytes (compressed).
    pub l1_max_bytes: u64,
    /// Maximum L2 SQLite cache target size in bytes before LRU eviction.
    pub l2_max_bytes: u64,
    /// Global upstream requests per second allowed toward TMDB.
    pub upstream_rps: u32,
    /// Global upstream burst capacity.
    pub upstream_burst: u32,
    /// Per-IP rate limit for cache hits (req/sec).
    pub ip_hit_rps: u32,
    /// Per-IP burst for cache hits.
    pub ip_hit_burst: u32,
    /// Per-IP rate limit for cache misses (req/sec).
    pub ip_miss_rps: u32,
    /// Per-IP burst for cache misses.
    pub ip_miss_burst: u32,
    /// Upstream request timeout.
    pub upstream_timeout: Duration,
    /// Whether to trust `CF-Connecting-IP` / `X-Forwarded-For` headers (behind Cloudflare/reverse proxy).
    pub trust_cf_header: bool,
    /// Optional shared bearer token to restrict `/3/*` to private self-hosted clients.
    pub relay_auth_token: Option<SecretString>,
    /// Optional bearer token protecting `/metrics` (if unset, `/metrics` is open on the bind interface).
    pub metrics_token: Option<SecretString>,
    /// Interval between background L2 cache pruning passes.
    pub prune_interval: Duration,
    /// Whether to emit JSON logs instead of human-readable logs.
    pub log_json: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_addr: SocketAddr = env_or("BIND_ADDR", "0.0.0.0:8080")
            .parse()
            .context("Invalid BIND_ADDR")?;

        let upstream_base_url = env_or("TMDB_UPSTREAM_URL", DEFAULT_TMDB_UPSTREAM_URL)
            .trim_end_matches('/')
            .to_string();

        let raw_token = std::env::var("TMDB_API_TOKEN")
            .context("TMDB_API_TOKEN environment variable is required")?;
        let trimmed_token = raw_token.trim().to_string();
        if trimmed_token.is_empty() {
            bail!("TMDB_API_TOKEN must not be empty");
        }

        let cache_db_path = PathBuf::from(env_or("CACHE_DB_PATH", "/data/cache.db"));
        let l1_max_bytes = parse_env("L1_MAX_BYTES", 128 * 1024 * 1024)?;
        let l2_max_bytes = parse_env("CACHE_MAX_BYTES", 2 * 1024 * 1024 * 1024)?;
        let upstream_rps = parse_env("UPSTREAM_RPS", 35)?;
        let upstream_burst = parse_env("UPSTREAM_BURST", 40)?;
        let ip_hit_rps = parse_env("IP_HIT_RPS", 60)?;
        let ip_hit_burst = parse_env("IP_HIT_BURST", 120)?;
        let ip_miss_rps = parse_env("IP_MISS_RPS", 8)?;
        let ip_miss_burst = parse_env("IP_MISS_BURST", 20)?;
        let upstream_timeout_secs = parse_env("UPSTREAM_TIMEOUT_SECS", 15)?;
        let trust_cf_header = parse_bool_env("TRUST_CF_HEADER", true);
        let prune_interval_secs = parse_env("PRUNE_INTERVAL_SECS", 900)?;
        let log_json = parse_bool_env("LOG_JSON", false);

        let relay_auth_token = opt_secret_env("RELAY_AUTH_TOKEN");
        let metrics_token = opt_secret_env("METRICS_TOKEN");

        Ok(Self {
            bind_addr,
            upstream_base_url,
            tmdb_api_token: SecretString::from(trimmed_token),
            cache_db_path,
            l1_max_bytes,
            l2_max_bytes,
            upstream_rps: upstream_rps.max(1),
            upstream_burst: upstream_burst.max(1),
            ip_hit_rps: ip_hit_rps.max(1),
            ip_hit_burst: ip_hit_burst.max(1),
            ip_miss_rps: ip_miss_rps.max(1),
            ip_miss_burst: ip_miss_burst.max(1),
            upstream_timeout: Duration::from_secs(upstream_timeout_secs.max(1)),
            trust_cf_header,
            relay_auth_token,
            metrics_token,
            prune_interval: Duration::from_secs(prune_interval_secs.max(10)),
            log_json,
        })
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn parse_env<T: std::str::FromStr>(key: &str, default: T) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    match std::env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<T>()
            .map_err(|e| anyhow::anyhow!("Invalid {key}='{raw}': {e}")),
        _ => Ok(default),
    }
}

fn parse_bool_env(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

fn opt_secret_env(key: &str) -> Option<SecretString> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(SecretString::from)
}
