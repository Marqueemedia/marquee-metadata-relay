use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use reqwest::{Client, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;

use crate::allowlist::CanonicalRequest;
use crate::config::DEFAULT_MAX_UPSTREAM_BYTES;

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
}

impl UpstreamClient {
    pub fn new(base_url: String, token: SecretString, timeout: Duration) -> Result<Self> {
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

        for attempt in 0..2 {
            let mut builder = self.http.get(&url).timeout(self.timeout);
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

            if status == StatusCode::TOO_MANY_REQUESTS && attempt == 0 {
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

            if status != StatusCode::OK && status != StatusCode::NOT_FOUND {
                bail!("Upstream TMDB returned HTTP {}", status.as_u16());
            }

            let body = read_bounded_bytes(resp, DEFAULT_MAX_UPSTREAM_BYTES).await?;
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
