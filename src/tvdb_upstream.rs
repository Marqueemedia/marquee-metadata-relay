use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use reqwest::{Client, StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, warn};

use crate::allowlist::CanonicalRequest;
use crate::cache::unix_now;
use crate::config::DEFAULT_MAX_UPSTREAM_BYTES;
use crate::limiter::Limiters;
use crate::metrics::Metrics;
use crate::upstream::{
    UpstreamResponse, build_hardened_http_client, format_snippet, jittered_delay,
    parse_retry_after_secs, read_bounded_bytes, read_error_snippet, validate_json_response,
};

/// Proactively refresh TVDB v4 JWTs after 24 days (TVDB tokens are valid ~30 days).
const TVDB_JWT_PROACTIVE_TTL: Duration = Duration::from_secs(24 * 24 * 3600);
const TVDB_LOGIN_TIMEOUT: Duration = Duration::from_secs(10);
const TVDB_LOGIN_MAX_BYTES: usize = 64 * 1024;
/// Cooldown after a failed `/login` so concurrent misses fail fast instead of hammering TVDB auth.
const TVDB_LOGIN_FAILURE_BACKOFF: Duration = Duration::from_secs(15);
const MAX_INLINE_429_RETRY_SECS: u64 = 3;

#[derive(Clone)]
struct CachedJwt {
    token: SecretString,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct TvdbLoginResponse {
    data: Option<TvdbLoginData>,
}

#[derive(Deserialize)]
struct TvdbLoginData {
    token: Option<String>,
}

/// Hardened upstream TVDB v4 client that manages `POST /login` JWT auth internally
/// with singleflight login deduplication, failure backoff cooldown, compare-and-invalidate
/// 401 refresh, transient connection retry, and jittered 429 cooldown.
#[derive(Clone)]
pub struct TvdbUpstreamClient {
    http: Client,
    base_url: String,
    api_key: SecretString,
    pin: Option<SecretString>,
    timeout: Duration,
    metrics: Arc<Metrics>,
    limiters: Limiters,
    jwt_cache: Arc<RwLock<Option<CachedJwt>>>,
    /// Serializes `/login` calls and records an optional cooldown deadline after login failures.
    login_backoff: Arc<Mutex<Option<Instant>>>,
}

impl TvdbUpstreamClient {
    pub fn new(
        base_url: String,
        api_key: SecretString,
        pin: Option<SecretString>,
        timeout: Duration,
        metrics: Arc<Metrics>,
        limiters: Limiters,
    ) -> Result<Self> {
        let http = build_hardened_http_client(timeout, "TVDB")?;

        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            pin: pin.filter(|p| !p.expose_secret().trim().is_empty()),
            timeout,
            metrics,
            limiters,
            jwt_cache: Arc::new(RwLock::new(None)),
            login_backoff: Arc::new(Mutex::new(None)),
        })
    }

    /// Remaining seconds until proactive TVDB JWT refresh (0 if no valid JWT is cached).
    pub async fn jwt_expires_in_secs(&self) -> u64 {
        let guard = self.jwt_cache.read().await;
        guard
            .as_ref()
            .and_then(|c| c.expires_at.checked_duration_since(Instant::now()))
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    async fn cached_valid_token(&self) -> Option<String> {
        let guard = self.jwt_cache.read().await;
        guard
            .as_ref()
            .filter(|c| Instant::now() < c.expires_at)
            .map(|c| c.token.expose_secret().to_string())
    }

    async fn login_locked(&self, max_wait: Duration) -> Result<String> {
        if let Err(reason) = self
            .limiters
            .acquire_tvdb_retry(unix_now(), max_wait.min(Duration::from_secs(2)))
            .await
        {
            bail!("Upstream TVDB v4 /login skipped ({reason})");
        }
        Metrics::inc(&self.metrics.tvdb_logins_total);
        let url = format!("{}/login", self.base_url);
        let key = self.api_key.expose_secret().trim();
        let payload = match &self.pin {
            Some(pin) => serde_json::json!({
                "apikey": key,
                "pin": pin.expose_secret().trim(),
            }),
            None => serde_json::json!({ "apikey": key }),
        };
        let body_bytes =
            serde_json::to_vec(&payload).context("Failed serializing TVDB login body")?;

        let resp = self
            .http
            .post(&url)
            .timeout(TVDB_LOGIN_TIMEOUT.min(max_wait))
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("Upstream TVDB v4 login request failed")?;

        let status = resp.status();
        if !status.is_success() {
            let snippet = read_error_snippet(resp).await;
            bail!(
                "Upstream TVDB v4 /login returned HTTP {}{}",
                status.as_u16(),
                format_snippet(&snippet)
            );
        }

        let bytes = read_bounded_bytes(resp, TVDB_LOGIN_MAX_BYTES).await?;
        let parsed: TvdbLoginResponse =
            serde_json::from_slice(&bytes).context("Invalid TVDB v4 /login JSON")?;
        let token = parsed
            .data
            .and_then(|d| d.token)
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .context("TVDB v4 /login succeeded without returning a JWT token")?;

        let mut guard = self.jwt_cache.write().await;
        *guard = Some(CachedJwt {
            token: SecretString::from(token.clone()),
            expires_at: Instant::now() + TVDB_JWT_PROACTIVE_TTL,
        });
        debug!("Refreshed upstream TVDB v4 JWT session");
        Ok(token)
    }

    async fn token(&self, max_wait: Duration) -> Result<String> {
        if let Some(tok) = self.cached_valid_token().await {
            return Ok(tok);
        }
        let mut backoff_until = self.login_backoff.lock().await;
        if let Some(tok) = self.cached_valid_token().await {
            return Ok(tok);
        }
        if let Some(until) = *backoff_until
            && Instant::now() < until
        {
            bail!("Upstream TVDB v4 /login temporarily in backoff after recent failure");
        }
        match self.login_locked(max_wait).await {
            Ok(tok) => {
                *backoff_until = None;
                Ok(tok)
            }
            Err(err) => {
                Metrics::inc(&self.metrics.tvdb_login_errors);
                *backoff_until = Some(Instant::now() + TVDB_LOGIN_FAILURE_BACKOFF);
                Err(err)
            }
        }
    }

    async fn invalidate_token_if_matches(&self, expected: &str) {
        let _guard = self.login_backoff.lock().await;
        let mut cache = self.jwt_cache.write().await;
        if cache
            .as_ref()
            .is_some_and(|c| c.token.expose_secret() == expected)
        {
            *cache = None;
        }
    }

    pub async fn fetch(&self, req: &CanonicalRequest) -> Result<UpstreamResponse> {
        let url = format!("{}{}", self.base_url, req.upstream_path);
        let started = Instant::now();
        // Keep retries comfortably inside the outer HTTP TimeoutLayer (`2 * timeout + 12s`).
        let deadline = started + self.timeout.saturating_mul(2) + Duration::from_secs(4);
        let mut refreshed_auth = false;
        let mut retried_rate_limit = false;
        let mut retried_transient = false;

        for _ in 0..4 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                bail!(
                    "Upstream TVDB request timed out before retry for {}",
                    req.upstream_path
                );
            };
            let token = self.token(rem).await?;
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                bail!(
                    "Upstream TVDB request timed out after login for {}",
                    req.upstream_path
                );
            };
            let mut builder = self
                .http
                .get(&url)
                .header(header::ACCEPT, "application/json")
                .bearer_auth(&token)
                .timeout(self.timeout.min(rem));
            if !req.query_pairs.is_empty() {
                builder = builder.query(&req.query_pairs);
            }

            let resp = match builder.send().await {
                Ok(r) => r,
                Err(e) => {
                    let retryable = (e.is_connect() || e.is_request()) && !e.is_timeout();
                    let safe_err = e.without_url();
                    if retryable && !retried_transient {
                        retried_transient = true;
                        warn!(
                            path = %req.upstream_path,
                            error = %safe_err,
                            "Transient TVDB connection error; retrying once"
                        );
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let Some(retry_rem) = deadline.checked_duration_since(Instant::now())
                        else {
                            return Err(safe_err).with_context(|| {
                                format!("Upstream TVDB request timed out for {}", req.upstream_path)
                            });
                        };
                        if let Err(reason) = self
                            .limiters
                            .acquire_tvdb_retry(unix_now(), retry_rem.min(Duration::from_secs(2)))
                            .await
                        {
                            return Err(safe_err).with_context(|| {
                                format!("Upstream TVDB retry skipped ({reason})")
                            });
                        }
                        Metrics::inc(&self.metrics.tvdb.upstream_requests);
                        continue;
                    }
                    return Err(safe_err).with_context(|| {
                        format!("Upstream TVDB request failed for {}", req.upstream_path)
                    });
                }
            };

            let status = resp.status();

            if status == StatusCode::UNAUTHORIZED && !refreshed_auth {
                refreshed_auth = true;
                Metrics::inc(&self.metrics.tvdb_401_refreshes);
                warn!(
                    path = %req.upstream_path,
                    "Upstream TVDB returned 401; invalidating cached JWT and retrying once"
                );
                self.invalidate_token_if_matches(&token).await;
                let Some(retry_rem) = deadline.checked_duration_since(Instant::now()) else {
                    bail!(
                        "Upstream TVDB request timed out after 401 for {}",
                        req.upstream_path
                    );
                };
                if let Err(reason) = self
                    .limiters
                    .acquire_tvdb_retry(unix_now(), retry_rem.min(Duration::from_secs(2)))
                    .await
                {
                    bail!("Upstream TVDB 401 retry skipped ({reason})");
                }
                Metrics::inc(&self.metrics.tvdb.upstream_requests);
                continue;
            }

            if status == StatusCode::TOO_MANY_REQUESTS {
                Metrics::inc(&self.metrics.tvdb.upstream_429);
                let retry_after = parse_retry_after_secs(&resp);
                let delay = jittered_delay(retry_after);
                self.limiters.tvdb_circuit().record_rate_limit(delay);
                let has_time = deadline
                    .checked_duration_since(Instant::now())
                    .is_some_and(|rem| rem > delay + Duration::from_secs(1));
                if !retried_rate_limit && retry_after <= MAX_INLINE_429_RETRY_SECS && has_time {
                    retried_rate_limit = true;
                    warn!(
                        path = %req.upstream_path,
                        retry_after_ms = delay.as_millis() as u64,
                        "Upstream TVDB returned 429; setting shared cooldown and retrying once"
                    );
                    tokio::time::sleep(delay).await;
                    let Some(retry_rem) = deadline.checked_duration_since(Instant::now()) else {
                        bail!("Upstream TVDB rate limited (deadline reached)");
                    };
                    if let Err(reason) = self
                        .limiters
                        .acquire_tvdb_retry(unix_now(), retry_rem.min(Duration::from_secs(2)))
                        .await
                    {
                        bail!("Upstream TVDB rate limited (retry skipped: {reason})");
                    }
                    Metrics::inc(&self.metrics.tvdb.upstream_requests);
                    continue;
                }
            }

            if status != StatusCode::OK && status != StatusCode::NOT_FOUND {
                let snippet = read_error_snippet(resp).await;
                bail!(
                    "Upstream TVDB returned HTTP {}{}",
                    status.as_u16(),
                    format_snippet(&snippet)
                );
            }

            if status == StatusCode::NOT_FOUND {
                Metrics::inc(&self.metrics.tvdb.upstream_404);
            }

            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = read_bounded_bytes(resp, DEFAULT_MAX_UPSTREAM_BYTES).await?;
            validate_json_response("TVDB", status, content_type.as_deref(), &body)?;
            self.metrics.tvdb.record_latency(started.elapsed());
            self.metrics.tvdb.record_upstream_bytes(body.len() as u64);

            return Ok(UpstreamResponse {
                status_code: status.as_u16(),
                body,
            });
        }

        bail!("Upstream TVDB request failed after retries")
    }
}
