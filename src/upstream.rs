use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use reqwest::{Client, StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;

use crate::allowlist::CanonicalRequest;
use crate::config::DEFAULT_MAX_UPSTREAM_BYTES;
use crate::metrics::Metrics;

const ERROR_SNIPPET_MAX_BYTES: usize = 256;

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
    metrics: Arc<Metrics>,
}

impl UpstreamClient {
    pub fn new(
        base_url: String,
        token: SecretString,
        timeout: Duration,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let http = Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(timeout)
            .user_agent(format!(
                "marquee-metadata-relay/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .context("Failed to build reqwest rustls client")?;

        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            timeout,
            metrics,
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

        for attempt in 0..2 {
            let mut builder = self
                .http
                .get(&url)
                .header(header::ACCEPT, "application/json")
                .timeout(self.timeout);
            if self.is_v4_bearer() {
                builder = builder.bearer_auth(self.normalized_token());
            } else {
                builder = builder.query(&[("api_key", self.normalized_token())]);
            }
            if !req.query_pairs.is_empty() {
                builder = builder.query(&req.query_pairs);
            }

            let resp = builder
                .send()
                .await
                .with_context(|| format!("Upstream TMDB request failed for {}", req.upstream_path))?;

            let status = resp.status();

            if status == StatusCode::TOO_MANY_REQUESTS {
                Metrics::inc(&self.metrics.tmdb.upstream_429);
                if attempt == 0 {
                    let retry_after = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(2)
                        .clamp(1, 10);
                    warn!(
                        path = %req.upstream_path,
                        retry_after_secs = retry_after,
                        "Upstream TMDB returned 429; retrying once"
                    );
                    tokio::time::sleep(Duration::from_secs(retry_after)).await;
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

            return Ok(UpstreamResponse {
                status_code: status.as_u16(),
                body,
            });
        }

        bail!("Upstream TMDB rate limited after retry")
    }
}

pub(crate) async fn read_bounded_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Result<Bytes> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("Upstream response too large ({len} bytes > {max_bytes})");
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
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
