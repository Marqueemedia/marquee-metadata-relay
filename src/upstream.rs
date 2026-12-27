use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use reqwest::{Client, StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;

use crate::allowlist::CanonicalRequest;
use crate::cache::unix_now;
use crate::config::DEFAULT_MAX_UPSTREAM_BYTES;
use crate::limiter::Limiters;
use crate::metrics::{Metrics, UpstreamErrorKind};

const ERROR_SNIPPET_MAX_BYTES: usize = 256;
/// Only sleep-and-retry in-request on short upstream 429s; longer Retry-Afters fail fast into
/// shared ProviderCircuit cooldown + STALE-IF-ERROR instead of pinning semaphore permits.
const MAX_INLINE_429_RETRY_SECS: u64 = 3;

#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub status_code: u16,
    pub body: Bytes,
}

#[derive(Clone)]
pub struct UpstreamClient {
    http: Client,
    base_url: String,
    token: SecretString,
    timeout: Duration,
    metrics: std::sync::Arc<Metrics>,
    limiters: Limiters,
}

impl UpstreamClient {
    pub fn new(
        base_url: String,
        token: SecretString,
        timeout: Duration,
        metrics: std::sync::Arc<Metrics>,
        limiters: Limiters,
    ) -> Result<Self> {
        let http = build_hardened_http_client(timeout, "TMDB")?;

        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            timeout,
            metrics,
            limiters,
        })
    }

    fn normalized_token(&self) -> &str {
        let trimmed = self.token.expose_secret().trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() > 7 && bytes[..7].eq_ignore_ascii_case(b"bearer ") {
            trimmed[7..].trim()
        } else {
            trimmed
        }
    }

    fn is_v4_bearer(&self) -> bool {
        let t = self.normalized_token();
        t.len() > 60 && t.contains('.')
    }

    pub async fn fetch(&self, req: &CanonicalRequest) -> Result<UpstreamResponse> {
        let url = format!("{}{}", self.base_url, req.upstream_path);
        let started = Instant::now();
        // Keep retries comfortably inside the outer HTTP TimeoutLayer (`2 * timeout + 12s`).
        let deadline = started + self.timeout.saturating_mul(2) + Duration::from_secs(4);
        let mut retried_rate_limit = false;
        let mut retried_transient = false;

        for _ in 0..3 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                bail!(
                    "Upstream TMDB request timed out before retry for {}",
                    req.upstream_path
                );
            };
            let mut builder = self
                .http
                .get(&url)
                .header(header::ACCEPT, "application/json")
                .timeout(self.timeout.min(rem));
            if self.is_v4_bearer() {
                builder = builder.bearer_auth(self.normalized_token());
            } else {
                builder = builder.query(&[("api_key", self.normalized_token())]);
            }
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
                            "Transient TMDB connection error; retrying once"
                        );
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let Some(retry_rem) = deadline.checked_duration_since(Instant::now())
                        else {
                            return Err(safe_err).with_context(|| {
                                format!("Upstream TMDB request timed out for {}", req.upstream_path)
                            });
                        };
                        if let Err(reason) = self
                            .limiters
                            .acquire_tmdb_retry(unix_now(), retry_rem.min(Duration::from_secs(2)))
                            .await
                        {
                            return Err(safe_err).with_context(|| {
                                format!("Upstream TMDB retry skipped ({reason})")
                            });
                        }
                        Metrics::inc(&self.metrics.tmdb.upstream_requests);
                        continue;
                    }
                    return Err(safe_err).with_context(|| {
                        format!("Upstream TMDB request failed for {}", req.upstream_path)
                    });
                }
            };

            let status = resp.status();

            if status == StatusCode::TOO_MANY_REQUESTS {
                Metrics::inc(&self.metrics.tmdb.upstream_429);
                let retry_after = parse_retry_after_secs(&resp);
                let delay = jittered_delay(retry_after);
                self.limiters.tmdb_circuit().record_rate_limit(delay);
                let has_time = deadline
                    .checked_duration_since(Instant::now())
                    .is_some_and(|rem| rem > delay + Duration::from_secs(1));
                if !retried_rate_limit && retry_after <= MAX_INLINE_429_RETRY_SECS && has_time {
                    retried_rate_limit = true;
                    warn!(
                        path = %req.upstream_path,
                        retry_after_ms = delay.as_millis() as u64,
                        "Upstream TMDB returned 429; setting shared cooldown and retrying once"
                    );
                    tokio::time::sleep(delay).await;
                    let Some(retry_rem) = deadline.checked_duration_since(Instant::now()) else {
                        bail!("Upstream TMDB rate limited (deadline reached)");
                    };
                    if let Err(reason) = self
                        .limiters
                        .acquire_tmdb_retry(unix_now(), retry_rem.min(Duration::from_secs(2)))
                        .await
                    {
                        bail!("Upstream TMDB rate limited (retry skipped: {reason})");
                    }
                    Metrics::inc(&self.metrics.tmdb.upstream_requests);
                    continue;
                }
            }

            if status != StatusCode::OK && status != StatusCode::NOT_FOUND {
                let snippet = read_error_snippet(resp).await;
                bail!(
                    "Upstream TMDB returned HTTP {}{}",
                    status.as_u16(),
                    format_snippet(&snippet)
                );
            }

            if status == StatusCode::NOT_FOUND {
                Metrics::inc(&self.metrics.tmdb.upstream_404);
            }

            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = read_bounded_bytes(resp, DEFAULT_MAX_UPSTREAM_BYTES).await?;
            validate_json_response("TMDB", status, content_type.as_deref(), &body)?;
            self.metrics.tmdb.record_latency(started.elapsed());
            self.metrics.tmdb.record_upstream_bytes(body.len() as u64);

            return Ok(UpstreamResponse {
                status_code: status.as_u16(),
                body,
            });
        }

        bail!("Upstream TMDB rate limited after retry")
    }
}

pub(crate) fn build_hardened_http_client(timeout: Duration, label: &str) -> Result<Client> {
    Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(timeout)
        .tcp_keepalive(Duration::from_secs(60))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(16)
        .http2_keep_alive_interval(Some(Duration::from_secs(30)))
        .http2_keep_alive_while_idle(true)
        .user_agent(format!(
            "marquee-metadata-relay/{}",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .with_context(|| format!("Failed to build reqwest rustls client for {label}"))
}

pub(crate) fn parse_retry_after_secs(resp: &reqwest::Response) -> u64 {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(2)
        .clamp(1, 10)
}

pub(crate) fn jittered_delay(base_secs: u64) -> Duration {
    let jitter_ms = fastrand::u64(50..=500);
    Duration::from_secs(base_secs) + Duration::from_millis(jitter_ms)
}

pub(crate) async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("Upstream response too large ({len} bytes > {max_bytes})");
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .context("Failed reading upstream response body")?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("Upstream response exceeded maximum size of {max_bytes} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

/// Ensures we never cache a stray HTML WAF/challenge/proxy page as a valid metadata JSON response.
pub(crate) fn validate_json_response(
    provider: &str,
    status: StatusCode,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<()> {
    let ct_is_json = content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
    let first_non_ws = body.iter().copied().find(|b| !b.is_ascii_whitespace());
    let looks_like_json = matches!(first_non_ws, Some(b'{' | b'['));

    if status == StatusCode::OK {
        if !looks_like_json || (content_type.is_some() && !ct_is_json) {
            bail!(
                "Upstream {provider} returned non-JSON 200 payload (content-type: {})",
                content_type.unwrap_or("missing")
            );
        }
    } else if status == StatusCode::NOT_FOUND
        && content_type.is_some()
        && !ct_is_json
        && !looks_like_json
    {
        bail!(
            "Upstream {provider} returned non-JSON 404 payload (content-type: {})",
            content_type.unwrap_or("missing")
        );
    }

    Ok(())
}

pub(crate) async fn read_error_snippet(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::with_capacity(ERROR_SNIPPET_MAX_BYTES);
    while buf.len() < ERROR_SNIPPET_MAX_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = ERROR_SNIPPET_MAX_BYTES - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

pub(crate) fn format_snippet(snippet: &str) -> String {
    if snippet.is_empty() {
        String::new()
    } else {
        format!(": {snippet}")
    }
}

/// Returns `true` for upstream error kinds that reflect provider health and should count
/// toward tripping the global circuit breaker. Client-triggered `4xx`/`429` and oversized payloads
/// return `false` so malformed client requests can never DoS the entire relay.
pub fn should_trip_circuit(kind: UpstreamErrorKind) -> bool {
    !matches!(
        kind,
        UpstreamErrorKind::Http4xx | UpstreamErrorKind::TooLarge
    )
}

/// Classifies an upstream error into a low-cardinality Grafana/Prometheus taxonomy label.
pub fn classify_upstream_error(err: &anyhow::Error) -> UpstreamErrorKind {
    for cause in err.chain() {
        if let Some(req_err) = cause.downcast_ref::<reqwest::Error>() {
            if req_err.is_timeout() {
                return UpstreamErrorKind::Timeout;
            }
            if req_err.is_connect() {
                return UpstreamErrorKind::Connect;
            }
        }
    }
    let msg = format!("{err:#}");
    if msg.contains("exceeded maximum size") || msg.contains("too large") {
        UpstreamErrorKind::TooLarge
    } else if msg.contains("non-JSON") || msg.contains("Invalid TVDB v4 /login JSON") {
        UpstreamErrorKind::InvalidJson
    } else if msg.contains("/login") || msg.contains("HTTP 401") || msg.contains("HTTP 403") {
        UpstreamErrorKind::Auth
    } else if msg.contains("returned HTTP 5") {
        UpstreamErrorKind::Http5xx
    } else if msg.contains("returned HTTP 4") || msg.contains("rate limited") {
        UpstreamErrorKind::Http4xx
    } else if msg.to_ascii_lowercase().contains("timed out") {
        UpstreamErrorKind::Timeout
    } else {
        UpstreamErrorKind::Other
    }
}
