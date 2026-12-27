mod mdblist;
mod session;
mod simkl;
mod tmdb;
mod trakt;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use reqwest::{Client, header as req_header};
use secrecy::SecretString;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::warn;
use url::form_urlencoded;

use crate::config::OAuthConfig;
use crate::limiter::extract_client_ip;
use crate::metrics::Metrics;
use crate::routes::verify_bearer;
use crate::upstream::{build_hardened_http_client, read_bounded_bytes};

use self::mdblist::{mdblist_device_code, mdblist_device_token, mdblist_refresh};
use self::session::{
    OAuthSession, anilist_callback, anilist_poll, anilist_start, mal_callback, mal_poll,
    mal_refresh, mal_start, trakt_callback, trakt_poll, trakt_start,
};
use self::simkl::{simkl_done, simkl_pin_poll, simkl_pin_start};
use self::tmdb::{tmdb_done, tmdb_poll, tmdb_start};
use self::trakt::{trakt_device_code, trakt_device_token, trakt_refresh};

pub(super) const MAX_OAUTH_REQ_BYTES: usize = 4096;
pub(super) const MAX_OAUTH_RESP_BYTES: usize = 64 * 1024;
const OAUTH_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const OAUTH_PENDING_TTL: Duration = Duration::from_secs(300);
pub(super) const OAUTH_COMPLETED_TTL: Duration = Duration::from_secs(60);
pub(super) const MAX_OAUTH_SESSIONS: usize = 10_000;
const MAX_OAUTH_INFLIGHT: usize = 32;
const OAUTH_INFLIGHT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

const PKCE_CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-";

const HTML_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

type KeyedIpLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

#[derive(Deserialize)]
pub(super) struct DeviceCodeBody {
    pub(super) device_code: String,
}

#[derive(Deserialize)]
pub(super) struct RefreshTokenBody {
    pub(super) refresh_token: String,
}

#[derive(Clone)]
pub struct OAuthBroker {
    pub(super) cfg: Arc<OAuthConfig>,
    pub(super) http: Client,
    pub(in crate::oauth) sessions: Arc<Mutex<HashMap<String, OAuthSession>>>,
    start_limiter: Arc<KeyedIpLimiter>,
    poll_limiter: Arc<KeyedIpLimiter>,
    upstream_inflight: Arc<Semaphore>,
    pub(super) metrics: Arc<Metrics>,
    trust_cf_header: bool,
    trust_xff_header: bool,
    block_browser_hotlink: bool,
    relay_auth_token: Option<SecretString>,
}

impl OAuthBroker {
    pub fn new(
        cfg: OAuthConfig,
        metrics: Arc<Metrics>,
        trust_cf_header: bool,
        trust_xff_header: bool,
        block_browser_hotlink: bool,
        relay_auth_token: Option<SecretString>,
    ) -> Result<Self> {
        let http = build_hardened_http_client(OAUTH_UPSTREAM_TIMEOUT, "OAuth")?;
        let start_rpm = cfg.start_rpm.max(1);
        let poll_rpm = cfg.poll_rpm.max(1);
        let start_burst = start_rpm.min(6);
        let poll_burst = poll_rpm.min(12);
        let start_quota = Quota::per_minute(NonZeroU32::new(start_rpm).expect("nz"))
            .allow_burst(NonZeroU32::new(start_burst).expect("nz"));
        let poll_quota = Quota::per_minute(NonZeroU32::new(poll_rpm).expect("nz"))
            .allow_burst(NonZeroU32::new(poll_burst).expect("nz"));

        Ok(Self {
            cfg: Arc::new(cfg),
            http,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            start_limiter: Arc::new(RateLimiter::keyed(start_quota)),
            poll_limiter: Arc::new(RateLimiter::keyed(poll_quota)),
            upstream_inflight: Arc::new(Semaphore::new(MAX_OAUTH_INFLIGHT)),
            metrics,
            trust_cf_header,
            trust_xff_header,
            block_browser_hotlink,
            relay_auth_token,
        })
    }

    pub fn active_sessions(&self) -> u64 {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len() as u64
    }

    pub fn inflight_active(&self) -> u64 {
        MAX_OAUTH_INFLIGHT.saturating_sub(self.upstream_inflight.available_permits()) as u64
    }

    pub fn inflight_limit(&self) -> u64 {
        MAX_OAUTH_INFLIGHT as u64
    }

    pub(super) async fn acquire_upstream_permit(
        &self,
    ) -> std::result::Result<OwnedSemaphorePermit, Response<Body>> {
        match tokio::time::timeout(
            OAUTH_INFLIGHT_ACQUIRE_TIMEOUT,
            Arc::clone(&self.upstream_inflight).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(oauth_overloaded(2)),
        }
    }

    /// Evicts expired in-memory OAuth sessions and shrinks per-IP rate-limiter DashMaps.
    pub fn cleanup(&self) {
        self.start_limiter.retain_recent();
        self.start_limiter.shrink_to_fit();
        self.poll_limiter.retain_recent();
        self.poll_limiter.shrink_to_fit();

        let now = Instant::now();
        let mut guard = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        guard.retain(|_, s| s.expires_at > now);
        if guard.capacity() > 1024 && guard.len() * 4 < guard.capacity() {
            guard.shrink_to_fit();
        }
    }

    pub fn providers_status(&self) -> Value {
        json!({
            "trakt": self.trakt_configured(),
            "tmdb": self.tmdb_configured(),
            "simkl": self.simkl_configured(),
            "anilist": self.anilist_configured(),
            "mal": self.mal_configured(),
            "mdblist": self.mdblist_configured(),
        })
    }

    pub(super) fn trakt_configured(&self) -> bool {
        self.cfg.trakt_client_id.is_some()
    }

    pub(super) fn tmdb_configured(&self) -> bool {
        self.cfg.tmdb_v4_read_token.is_some()
    }

    pub(super) fn simkl_configured(&self) -> bool {
        self.cfg.simkl_client_id.is_some()
    }

    pub(super) fn anilist_configured(&self) -> bool {
        self.cfg.anilist_client_id.is_some() && self.cfg.anilist_client_secret.is_some()
    }

    pub(super) fn mal_configured(&self) -> bool {
        self.cfg.mal_client_id.is_some() && self.cfg.mal_client_secret.is_some()
    }

    pub(super) fn mdblist_configured(&self) -> bool {
        self.cfg.mdblist_client_id.is_some()
    }

    fn check_start_rate(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
        let ip = extract_client_ip(headers, peer, self.trust_cf_header, self.trust_xff_header);
        if self.start_limiter.check_key(&ip).is_ok() {
            true
        } else {
            Metrics::inc(&self.metrics.oauth.rate_limited_total);
            false
        }
    }

    pub(super) fn check_poll_rate(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
        let ip = extract_client_ip(headers, peer, self.trust_cf_header, self.trust_xff_header);
        if self.poll_limiter.check_key(&ip).is_ok() {
            true
        } else {
            Metrics::inc(&self.metrics.oauth.rate_limited_total);
            false
        }
    }

    /// Enforces per-IP rate limiting, optional private-relay Bearer auth, and browser hotlink/CSRF
    /// rejection on programmatic JSON `/oauth/*` endpoints (not browser redirect `/callback` or `/done`).
    pub(super) fn guard_api_request(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        use_start_bucket: bool,
    ) -> std::result::Result<(), Response<Body>> {
        let allowed = if use_start_bucket {
            self.check_start_rate(headers, peer)
        } else {
            self.check_poll_rate(headers, peer)
        };
        if !allowed {
            return Err(oauth_rate_limited(2));
        }
        if let Some(ref expected) = self.relay_auth_token
            && !verify_bearer(headers, expected)
        {
            return Err(oauth_json(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "unauthorized" }),
            ));
        }
        if self.block_browser_hotlink
            && (headers.contains_key(header::ORIGIN) || headers.contains_key(header::REFERER))
        {
            return Err(oauth_json(
                StatusCode::FORBIDDEN,
                json!({ "error": "browser_hotlink_forbidden" }),
            ));
        }
        Ok(())
    }

    pub(super) fn upstream_error(
        &self,
        provider: &'static str,
        reason: impl std::fmt::Display,
    ) -> Response<Body> {
        Metrics::inc(&self.metrics.oauth.upstream_errors_total);
        warn!(provider, reason = %reason, "OAuth upstream request failed");
        oauth_json(
            StatusCode::BAD_GATEWAY,
            json!({ "error": "upstream_error" }),
        )
    }

    pub(super) async fn post_json(
        &self,
        url: &str,
        payload: &Value,
        extra_headers: &[(&str, &str)],
        bearer: Option<&str>,
    ) -> std::result::Result<reqwest::Response, reqwest::Error> {
        let mut req = self
            .http
            .post(url)
            .header(req_header::ACCEPT, "application/json")
            .header(req_header::CONTENT_TYPE, "application/json")
            .body(payload.to_string());
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        for &(k, v) in extra_headers {
            req = req.header(k, v);
        }
        req.send().await
    }

    pub(super) async fn post_form(
        &self,
        url: &str,
        pairs: &[(&str, &str)],
    ) -> std::result::Result<reqwest::Response, reqwest::Error> {
        // Finish serialization in a non-async block so the resulting future stays `Send`.
        let form_body = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            for &(k, v) in pairs {
                form.append_pair(k, v);
            }
            form.finish()
        };
        self.http
            .post(url)
            .header(req_header::ACCEPT, "application/json")
            .header(
                req_header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form_body)
            .send()
            .await
    }

    pub(super) async fn parse_oauth_json(
        &self,
        provider: &'static str,
        resp: reqwest::Response,
    ) -> std::result::Result<Value, Response<Body>> {
        let bytes = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES)
            .await
            .map_err(|_| self.upstream_error(provider, "response_too_large"))?;
        serde_json::from_slice::<Value>(&bytes)
            .map_err(|_| self.upstream_error(provider, "invalid_json"))
    }
}

pub fn oauth_router(broker: OAuthBroker) -> Router {
    Router::new()
        .route("/providers", get(providers_handler))
        // Trakt (PKCE callback + poll, legacy device code when secret is set, and refresh)
        .route("/trakt/start", post(trakt_start))
        .route("/trakt/callback", get(trakt_callback))
        .route("/trakt/poll", post(trakt_poll))
        .route("/trakt/device/code", post(trakt_device_code))
        .route("/trakt/device/token", post(trakt_device_token))
        .route("/trakt/refresh", post(trakt_refresh))
        // TMDB v4 (stateless request_token + done + poll)
        .route("/tmdb/start", post(tmdb_start))
        .route("/tmdb/done", get(tmdb_done))
        .route("/tmdb/poll", post(tmdb_poll))
        // Simkl (stateless native PIN flow)
        .route("/simkl/pin/start", post(simkl_pin_start))
        .route("/simkl/done", get(simkl_done))
        .route("/simkl/pin/poll", post(simkl_pin_poll))
        // MDBList (stateless device code + refresh)
        .route("/mdblist/device/code", post(mdblist_device_code))
        .route("/mdblist/device/token", post(mdblist_device_token))
        .route("/mdblist/refresh", post(mdblist_refresh))
        // AniList (short-TTL callback + one-time poll)
        .route("/anilist/start", post(anilist_start))
        .route("/anilist/callback", get(anilist_callback))
        .route("/anilist/poll", post(anilist_poll))
        // MyAnimeList (short-TTL callback + PKCE plain + one-time poll + refresh)
        .route("/mal/start", post(mal_start))
        .route("/mal/callback", get(mal_callback))
        .route("/mal/poll", post(mal_poll))
        .route("/mal/refresh", post(mal_refresh))
        .with_state(broker)
}

async fn providers_handler(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), false) {
        return resp;
    }
    oauth_json(StatusCode::OK, broker.providers_status())
}

// ---------------------------------------------------------------------------
// Shared Helpers: Security Headers, Body Bounds, Crypto
// ---------------------------------------------------------------------------

fn apply_oauth_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

pub(super) fn oauth_json(status: StatusCode, body: Value) -> Response<Body> {
    let payload = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Body::from(payload));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    apply_oauth_security_headers(headers);
    resp
}

pub(super) fn oauth_html(status: StatusCode, html: &'static str) -> Response<Body> {
    let mut resp = Response::new(Body::from(html));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(HTML_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    apply_oauth_security_headers(headers);
    resp
}

pub(super) fn provider_not_configured() -> Response<Body> {
    oauth_json(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({ "error": "provider_not_configured" }),
    )
}

pub(super) fn classify_reqwest_err(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_redirect() {
        "redirect"
    } else {
        "transport"
    }
}

fn oauth_overloaded(retry_after_secs: u64) -> Response<Body> {
    let mut resp = oauth_json(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({ "error": "oauth_overloaded" }),
    );
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

pub(super) fn oauth_rate_limited(retry_after_secs: u64) -> Response<Body> {
    let mut resp = oauth_json(
        StatusCode::TOO_MANY_REQUESTS,
        json!({ "error": "rate_limited" }),
    );
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

pub(super) async fn reject_oversized_empty_body(
    headers: &HeaderMap,
    body: Body,
) -> std::result::Result<(), Response<Body>> {
    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && len > MAX_OAUTH_REQ_BYTES
    {
        return Err(oauth_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "payload_too_large" }),
        ));
    }
    let Ok(bytes) = to_bytes(body, MAX_OAUTH_REQ_BYTES).await else {
        return Err(oauth_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "payload_too_large" }),
        ));
    };
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    // Non-empty bodies on `/start` & `/device/code` must be JSON objects (blocks CORS-simple text/plain POSTs).
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));
    if !is_json {
        return Err(oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "expected_json_content_type" }),
        ));
    }
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(_)) => Ok(()),
        _ => Err(oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_json" }),
        )),
    }
}

pub(super) async fn parse_json_body<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
) -> std::result::Result<T, Response<Body>> {
    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && len > MAX_OAUTH_REQ_BYTES
    {
        return Err(oauth_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "payload_too_large" }),
        ));
    }
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));
    if !is_json {
        return Err(oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "expected_json_content_type" }),
        ));
    }
    let Ok(bytes) = to_bytes(body, MAX_OAUTH_REQ_BYTES).await else {
        return Err(oauth_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "payload_too_large" }),
        ));
    };
    serde_json::from_slice(&bytes)
        .map_err(|_| oauth_json(StatusCode::BAD_REQUEST, json!({ "error": "invalid_json" })))
}

pub(super) fn random_base64url(num_bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG failure: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub(super) fn random_pkce_verifier(len: usize) -> Result<String> {
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG failure: {e}"))?;
        for &b in &buf {
            // Rejection sampling to avoid modulo bias (66 * 3 = 198).
            if b < 198 {
                out.push(PKCE_CHARSET[(b as usize) % PKCE_CHARSET.len()] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

pub(super) fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(input));
    out
}

pub(super) fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn is_valid_state_token(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_csprng_tokens_and_pkce_verifiers() {
        let s1 = random_base64url(32).unwrap();
        let s2 = random_base64url(32).unwrap();
        assert_ne!(s1, s2);
        assert!(is_valid_state_token(&s1));
        assert_eq!(s1.len(), 43); // 32 bytes base64url unpadded

        let v = random_pkce_verifier(64).unwrap();
        assert_eq!(v.len(), 64);
        assert!(v.bytes().all(|b| PKCE_CHARSET.contains(&b)));
    }
}
