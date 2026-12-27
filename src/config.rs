use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use secrecy::SecretString;

pub const DEFAULT_TMDB_UPSTREAM_URL: &str = "https://api.themoviedb.org/3";
pub const DEFAULT_TVDB_UPSTREAM_URL: &str = "https://api4.thetvdb.com/v4";
pub const DEFAULT_OAUTH_BASE_URL: &str = "https://metadata.getmarquee.org";
pub const DEFAULT_MAX_UPSTREAM_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// Public base URL used for OAuth redirect/callback URLs (default `https://metadata.getmarquee.org`).
    pub public_base_url: String,
    /// TMDB v4 Read Access Token (falls back to `TMDB_API_TOKEN` when it is a v4 JWT bearer).
    pub tmdb_v4_read_token: Option<SecretString>,
    pub trakt_client_id: Option<String>,
    pub trakt_client_secret: Option<SecretString>,
    pub simkl_client_id: Option<String>,
    pub anilist_client_id: Option<String>,
    pub anilist_client_secret: Option<SecretString>,
    pub mal_client_id: Option<String>,
    pub mal_client_secret: Option<SecretString>,
    pub mdblist_client_id: Option<String>,
    pub mdblist_client_secret: Option<SecretString>,
    /// Per-IP rate limit (req/min) for `/oauth/*/start`, `/device/code`, `/refresh`.
    pub start_rpm: u32,
    /// Per-IP rate limit (req/min) for `/oauth/*/poll`, `/device/token`, `/callback`, `/providers`.
    pub poll_rpm: u32,
    /// Overridable upstream bases (defaults to production provider URLs; overridable in tests).
    pub trakt_api_base: String,
    pub trakt_auth_base: String,
    pub tmdb_v4_api_base: String,
    pub tmdb_auth_base: String,
    pub simkl_api_base: String,
    pub anilist_base: String,
    pub mal_base: String,
    pub mdblist_base: String,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            public_base_url: DEFAULT_OAUTH_BASE_URL.to_string(),
            tmdb_v4_read_token: None,
            trakt_client_id: None,
            trakt_client_secret: None,
            simkl_client_id: None,
            anilist_client_id: None,
            anilist_client_secret: None,
            mal_client_id: None,
            mal_client_secret: None,
            mdblist_client_id: None,
            mdblist_client_secret: None,
            start_rpm: 30,
            poll_rpm: 60,
            trakt_api_base: "https://api.trakt.tv".to_string(),
            trakt_auth_base: "https://trakt.tv".to_string(),
            tmdb_v4_api_base: "https://api.themoviedb.org/4".to_string(),
            tmdb_auth_base: "https://www.themoviedb.org".to_string(),
            simkl_api_base: "https://api.simkl.com".to_string(),
            anilist_base: "https://anilist.co".to_string(),
            mal_base: "https://myanimelist.net".to_string(),
            mdblist_base: "https://api.mdblist.com".to_string(),
        }
    }
}

impl OAuthConfig {
    pub fn from_env(tmdb_api_token: Option<&SecretString>) -> Result<Self> {
        use secrecy::ExposeSecret;

        let public_base_url = validate_http_url(
            "OAUTH_BASE_URL",
            &env_or("OAUTH_BASE_URL", DEFAULT_OAUTH_BASE_URL),
        )?;

        // Reuse TMDB_API_TOKEN as TMDB v4 Read Access Token if TMDB_V4_READ_TOKEN is unset and
        // TMDB_API_TOKEN looks like a JWT v4 bearer token. Also strip accidental leading `Bearer `
        // when TMDB_V4_READ_TOKEN is provided explicitly.
        let tmdb_v4_read_token = opt_secret_env("TMDB_V4_READ_TOKEN")
            .map(|tok| SecretString::from(strip_bearer_prefix(tok.expose_secret()).to_string()))
            .or_else(|| {
                tmdb_api_token.and_then(|tok| {
                    let stripped = strip_bearer_prefix(tok.expose_secret());
                    if stripped.len() > 60 && stripped.contains('.') {
                        Some(SecretString::from(stripped.to_string()))
                    } else {
                        None
                    }
                })
            });

        let start_rpm = parse_env("OAUTH_START_RPM", 30u32)?.max(1);
        let poll_rpm = parse_env("OAUTH_POLL_RPM", 60u32)?.max(1);

        Ok(Self {
            public_base_url,
            tmdb_v4_read_token,
            trakt_client_id: opt_str_env("TRAKT_CLIENT_ID"),
            trakt_client_secret: opt_secret_env("TRAKT_CLIENT_SECRET"),
            simkl_client_id: opt_str_env("SIMKL_CLIENT_ID"),
            anilist_client_id: opt_str_env("ANILIST_CLIENT_ID"),
            anilist_client_secret: opt_secret_env("ANILIST_CLIENT_SECRET"),
            mal_client_id: opt_str_env("MAL_CLIENT_ID"),
            mal_client_secret: opt_secret_env("MAL_CLIENT_SECRET"),
            mdblist_client_id: opt_str_env("MDBLIST_CLIENT_ID"),
            mdblist_client_secret: opt_secret_env("MDBLIST_CLIENT_SECRET"),
            start_rpm,
            poll_rpm,
            ..Self::default()
        })
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Socket address to bind the HTTP server to.
    pub bind_addr: SocketAddr,
    /// Upstream TMDB v3 base URL (overridable for tests).
    pub upstream_base_url: String,
    /// Optional TMDB v4 Read Access Token (Bearer) or v3 API key.
    pub tmdb_api_token: Option<SecretString>,
    /// Upstream TVDB v4 base URL (overridable for tests).
    pub tvdb_upstream_base_url: String,
    /// Optional TVDB v4 developer/project API key.
    pub tvdb_api_key: Option<SecretString>,
    /// Optional TVDB v4 subscriber PIN.
    pub tvdb_pin: Option<SecretString>,
    /// SQLite database path for persistent L2 cache.
    pub cache_db_path: PathBuf,
    /// Maximum L1 in-memory cache size in bytes (compressed).
    pub l1_max_bytes: u64,
    /// Maximum L2 SQLite cache target size in bytes before LRU eviction.
    pub l2_max_bytes: u64,
    /// Global upstream requests per second allowed toward TMDB.
    pub upstream_rps: u32,
    /// Global upstream burst capacity toward TMDB.
    pub upstream_burst: u32,
    /// Global upstream requests per second allowed toward TVDB.
    pub tvdb_upstream_rps: u32,
    /// Global upstream burst capacity toward TVDB.
    pub tvdb_upstream_burst: u32,
    /// Maximum concurrent in-flight upstream requests to TMDB.
    pub max_inflight_tmdb: usize,
    /// Maximum concurrent in-flight upstream requests to TVDB.
    pub max_inflight_tvdb: usize,
    /// Maximum concurrent background stale-while-revalidate refreshes.
    pub max_concurrent_swr: usize,
    /// Maximum time a cache miss waits for an upstream rate-limit/concurrency slot before shedding with 503.
    pub upstream_max_wait: Duration,
    /// Maximum total concurrent incoming HTTP requests accepted by the relay.
    pub max_concurrent_requests: usize,
    /// Per-IP rate limit for cache hits (req/sec).
    pub ip_hit_rps: u32,
    /// Per-IP burst for cache hits.
    pub ip_hit_burst: u32,
    /// Per-IP rate limit for cache misses (req/sec).
    pub ip_miss_rps: u32,
    /// Per-IP burst for cache misses.
    pub ip_miss_burst: u32,
    /// Stricter per-IP rate limit for high-cardinality routes (`/search/*`, `/discover/movie`).
    pub ip_search_rps: u32,
    /// Per-IP burst for high-cardinality routes.
    pub ip_search_burst: u32,
    /// Rolling UTC daily upstream request budget for TMDB (`0` = unlimited).
    pub tmdb_daily_quota: u64,
    /// Rolling UTC daily upstream request budget for TVDB (`0` = unlimited).
    pub tvdb_daily_quota: u64,
    /// Reject `/3/*` and `/v4/*` requests carrying browser `Origin` or `Referer` headers with `403`.
    pub block_browser_hotlink: bool,
    /// Optional required `User-Agent` prefix (e.g. `Marquee/`); requests not matching return `403`.
    pub require_user_agent_prefix: Option<String>,
    /// Upstream request timeout.
    pub upstream_timeout: Duration,
    /// Whether to trust `CF-Connecting-IP` (behind Cloudflare Tunnel / CDN).
    pub trust_cf_header: bool,
    /// Whether to trust `X-Forwarded-For` rightmost proxy-appended IP (for non-Cloudflare reverse proxies like Caddy/Nginx).
    pub trust_xff_header: bool,
    /// Optional shared bearer token to restrict `/3/*` and `/v4/*` to private self-hosted clients.
    pub relay_auth_token: Option<SecretString>,
    /// Optional bearer token protecting `/metrics` (if unset, `/metrics` is open on the bind interface).
    pub metrics_token: Option<SecretString>,
    /// Interval between background L2 cache pruning passes.
    pub prune_interval: Duration,
    /// Interval between background TVDB `/updates` cache invalidation polls (0 = disabled).
    pub tvdb_sync_updates_interval: Duration,
    /// Interval between background TMDB `/movie/changes` & `/tv/changes` invalidation polls (0 = disabled).
    pub tmdb_sync_changes_interval: Duration,
    /// OAuth broker configuration for `/oauth/*` endpoints.
    pub oauth: OAuthConfig,
    /// Whether to emit JSON logs instead of human-readable logs.
    pub log_json: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_addr: SocketAddr = env_or("BIND_ADDR", "0.0.0.0:8080")
            .parse()
            .context("Invalid BIND_ADDR")?;

        let upstream_base_url = validate_http_url(
            "TMDB_UPSTREAM_URL",
            &env_or("TMDB_UPSTREAM_URL", DEFAULT_TMDB_UPSTREAM_URL),
        )?;
        let tmdb_api_token = opt_secret_env("TMDB_API_TOKEN");

        let tvdb_upstream_base_url = validate_http_url(
            "TVDB_UPSTREAM_URL",
            &env_or("TVDB_UPSTREAM_URL", DEFAULT_TVDB_UPSTREAM_URL),
        )?;
        let tvdb_api_key = opt_secret_env("TVDB_API_KEY");
        let tvdb_pin = opt_secret_env("TVDB_PIN");

        if tmdb_api_token.is_none() && tvdb_api_key.is_none() {
            bail!(
                "At least one upstream credential is required: set TMDB_API_TOKEN and/or TVDB_API_KEY"
            );
        }

        let cache_db_path = PathBuf::from(env_or("CACHE_DB_PATH", "/data/cache.db"));
        let l1_max_bytes = parse_env("L1_MAX_BYTES", 128 * 1024 * 1024)?;
        let l2_max_bytes =
            parse_env("CACHE_MAX_BYTES", 2 * 1024 * 1024 * 1024)?.max(16 * 1024 * 1024);
        let upstream_rps = parse_env("UPSTREAM_RPS", 35)?;
        let upstream_burst = parse_env("UPSTREAM_BURST", 40)?;
        let tvdb_upstream_rps = parse_env("TVDB_UPSTREAM_RPS", 15)?;
        let tvdb_upstream_burst = parse_env("TVDB_UPSTREAM_BURST", 20)?;
        let max_inflight_tmdb = parse_env("MAX_INFLIGHT_TMDB", 32usize)?;
        let max_inflight_tvdb = parse_env("MAX_INFLIGHT_TVDB", 16usize)?;
        let max_concurrent_swr = parse_env("MAX_CONCURRENT_SWR", 8usize)?;
        let upstream_max_wait_ms = parse_env("UPSTREAM_MAX_WAIT_MS", 5000u64)?;
        let max_concurrent_requests = parse_env("MAX_CONCURRENT_REQUESTS", 512usize)?;
        let ip_hit_rps = parse_env("IP_HIT_RPS", 60)?;
        let ip_hit_burst = parse_env("IP_HIT_BURST", 120)?;
        let ip_miss_rps = parse_env("IP_MISS_RPS", 8)?;
        let ip_miss_burst = parse_env("IP_MISS_BURST", 20)?;
        let ip_search_rps = parse_env("IP_SEARCH_RPS", 6)?;
        let ip_search_burst = parse_env("IP_SEARCH_BURST", 20)?;
        let tmdb_daily_quota = parse_env("TMDB_DAILY_QUOTA", 200_000u64)?;
        let tvdb_daily_quota = parse_env("TVDB_DAILY_QUOTA", 100_000u64)?;
        let block_browser_hotlink = parse_bool_env("BLOCK_BROWSER_HOTLINK", true)?;
        let require_user_agent_prefix = opt_str_env("REQUIRE_USER_AGENT_PREFIX");
        let upstream_timeout_secs = parse_env("UPSTREAM_TIMEOUT_SECS", 15)?;
        let trust_cf_header = parse_bool_env("TRUST_CF_HEADER", false)?;
        let trust_xff_header = parse_bool_env("TRUST_XFF_HEADER", false)?;
        let prune_interval_secs = parse_env("PRUNE_INTERVAL_SECS", 900)?;
        let tvdb_sync_updates_secs = parse_env("TVDB_SYNC_UPDATES_SECS", 900u64)?;
        let tmdb_sync_changes_secs = parse_env("TMDB_SYNC_CHANGES_SECS", 3600u64)?;
        let log_json = parse_bool_env("LOG_JSON", false)?;

        let relay_auth_token = opt_secret_env("RELAY_AUTH_TOKEN")
            .or_else(|| opt_secret_env("MARQUEE_METADATA_RELAY_TOKEN"));
        let metrics_token = opt_secret_env("METRICS_TOKEN");
        let oauth = OAuthConfig::from_env(tmdb_api_token.as_ref())?;

        Ok(Self {
            bind_addr,
            upstream_base_url,
            tmdb_api_token,
            tvdb_upstream_base_url,
            tvdb_api_key,
            tvdb_pin,
            cache_db_path,
            l1_max_bytes,
            l2_max_bytes,
            upstream_rps: upstream_rps.max(1),
            upstream_burst: upstream_burst.max(1),
            tvdb_upstream_rps: tvdb_upstream_rps.max(1),
            tvdb_upstream_burst: tvdb_upstream_burst.max(1),
            max_inflight_tmdb: max_inflight_tmdb.max(1),
            max_inflight_tvdb: max_inflight_tvdb.max(1),
            max_concurrent_swr: max_concurrent_swr.max(1),
            upstream_max_wait: Duration::from_millis(upstream_max_wait_ms.max(50)),
            max_concurrent_requests: max_concurrent_requests.max(16),
            ip_hit_rps: ip_hit_rps.max(1),
            ip_hit_burst: ip_hit_burst.max(1),
            ip_miss_rps: ip_miss_rps.max(1),
            ip_miss_burst: ip_miss_burst.max(1),
            ip_search_rps: ip_search_rps.max(1),
            ip_search_burst: ip_search_burst.max(1),
            tmdb_daily_quota,
            tvdb_daily_quota,
            block_browser_hotlink,
            require_user_agent_prefix,
            upstream_timeout: Duration::from_secs(upstream_timeout_secs.max(1)),
            trust_cf_header,
            trust_xff_header,
            relay_auth_token,
            metrics_token,
            prune_interval: Duration::from_secs(prune_interval_secs.max(10)),
            tvdb_sync_updates_interval: Duration::from_secs(tvdb_sync_updates_secs),
            tmdb_sync_changes_interval: Duration::from_secs(tmdb_sync_changes_secs),
            oauth,
            log_json,
        })
    }
}

pub(crate) fn strip_bearer_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() > 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"bearer ") {
        trimmed[7..].trim()
    } else {
        trimmed
    }
}

fn validate_http_url(key: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed =
        url::Url::parse(trimmed).map_err(|e| anyhow::anyhow!("Invalid {key}='{trimmed}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
        bail!("Invalid {key}='{trimmed}': must be an http:// or https:// URL with a host");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("Invalid {key}='{trimmed}': base URL must not contain query string or fragment");
    }
    Ok(trimmed.to_string())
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

fn parse_bool_env(key: &str, default: bool) -> Result<bool> {
    match std::env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => parse_bool_str(key, &raw),
        _ => Ok(default),
    }
}

fn parse_bool_str(key: &str, raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("Invalid boolean {key}='{raw}' (expected true/false/1/0/yes/no/on/off)"),
    }
}

fn opt_str_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn opt_secret_env(key: &str) -> Option<SecretString> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(SecretString::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_str_accepts_valid_and_rejects_typos() {
        assert!(parse_bool_str("K", "true").unwrap());
        assert!(parse_bool_str("K", "1").unwrap());
        assert!(parse_bool_str("K", "YES").unwrap());
        assert!(!parse_bool_str("K", "false").unwrap());
        assert!(!parse_bool_str("K", "0").unwrap());
        assert!(!parse_bool_str("K", "off").unwrap());
        assert!(parse_bool_str("K", "flase").is_err());
        assert!(parse_bool_str("K", "treu").is_err());
    }

    #[test]
    fn validate_http_url_checks_scheme_and_host() {
        assert_eq!(
            validate_http_url("OAUTH_BASE_URL", "https://metadata.getmarquee.org/").unwrap(),
            "https://metadata.getmarquee.org"
        );
        assert_eq!(
            validate_http_url("TMDB_UPSTREAM_URL", "http://127.0.0.1:8080/3/").unwrap(),
            "http://127.0.0.1:8080/3"
        );
        assert!(validate_http_url("OAUTH_BASE_URL", "metadata.getmarquee.org").is_err());
        assert!(validate_http_url("OAUTH_BASE_URL", "ftp://example.com").is_err());
        assert!(validate_http_url("OAUTH_BASE_URL", "javascript:alert(1)").is_err());
        assert!(validate_http_url("OAUTH_BASE_URL", "https://example.com?a=1").is_err());
        assert!(validate_http_url("OAUTH_BASE_URL", "https://example.com#frag").is_err());
        assert_eq!(strip_bearer_prefix("Bearer eyJ.abc.def"), "eyJ.abc.def");
        assert_eq!(strip_bearer_prefix("BEARER   xyz"), "xyz");
        assert_eq!(strip_bearer_prefix("xyz"), "xyz");
    }
}
