use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Extension, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use reqwest::{Client, header as req_header};
use secrecy::{ExposeSecret, SecretString};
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

const MAX_OAUTH_REQ_BYTES: usize = 4096;
const MAX_OAUTH_RESP_BYTES: usize = 64 * 1024;
const OAUTH_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
const OAUTH_PENDING_TTL: Duration = Duration::from_secs(300);
const OAUTH_COMPLETED_TTL: Duration = Duration::from_secs(60);
const MAX_OAUTH_SESSIONS: usize = 10_000;
const MAX_OAUTH_INFLIGHT: usize = 32;
const OAUTH_INFLIGHT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

const PKCE_CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-";

const HTML_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'";

const HTML_TMDB_DONE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TMDB Connected</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>TMDB Account Approved</h1><p>TMDB account approved &mdash; you can close this tab and return to Marquee.</p></main></body></html>"#;

const HTML_SIMKL_DONE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Simkl Connected</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Simkl Account Connected</h1><p>Connected to Marquee &mdash; you can close this tab and return to Marquee.</p></main></body></html>"#;

const HTML_OAUTH_CONNECTED: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connected to Marquee</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Connected to Marquee</h1><p>Connected to Marquee &mdash; you can close this tab and return to Marquee.</p></main></body></html>"#;

const HTML_OAUTH_DENIED: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorization Cancelled</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Authorization Cancelled</h1><p>Authorization cancelled. You can close this tab and return to Marquee.</p></main></body></html>"#;

const HTML_OAUTH_ERROR: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorization Error</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Authorization Failed</h1><p>This authorization session is invalid or has expired. Please start again from Marquee.</p></main></body></html>"#;

type KeyedIpLimiter = RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>;

enum SessionState {
    Pending {
        code_verifier: Option<SecretString>,
    },
    /// Code exchange is currently in flight; rejects duplicate callbacks atomically.
    Exchanging,
    Denied,
    Authorized {
        access_token: SecretString,
        refresh_token: Option<SecretString>,
        expires_in: Option<u64>,
        created_at: Option<u64>,
        token_type: Option<String>,
    },
}

struct OAuthSession {
    poll_secret_hash: [u8; 32],
    state: SessionState,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct OAuthBroker {
    cfg: Arc<OAuthConfig>,
    http: Client,
    sessions: Arc<Mutex<HashMap<String, OAuthSession>>>,
    start_limiter: Arc<KeyedIpLimiter>,
    poll_limiter: Arc<KeyedIpLimiter>,
    upstream_inflight: Arc<Semaphore>,
    metrics: Arc<Metrics>,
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

    async fn acquire_upstream_permit(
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

    fn trakt_configured(&self) -> bool {
        self.cfg.trakt_client_id.is_some()
    }

    fn tmdb_configured(&self) -> bool {
        self.cfg.tmdb_v4_read_token.is_some()
    }

    fn simkl_configured(&self) -> bool {
        self.cfg.simkl_client_id.is_some()
    }

    fn anilist_configured(&self) -> bool {
        self.cfg.anilist_client_id.is_some() && self.cfg.anilist_client_secret.is_some()
    }

    fn mal_configured(&self) -> bool {
        self.cfg.mal_client_id.is_some() && self.cfg.mal_client_secret.is_some()
    }

    fn mdblist_configured(&self) -> bool {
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

    fn check_poll_rate(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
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
    fn guard_api_request(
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

    fn upstream_error(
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

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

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
// Trakt
// ---------------------------------------------------------------------------

async fn trakt_device_code(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    if let Err(resp) = reject_oversized_empty_body(&headers, body).await {
        return resp;
    }
    let Some(ref client_id) = broker.cfg.trakt_client_id else {
        return provider_not_configured();
    };
    if broker.cfg.trakt_client_secret.is_none() {
        return provider_not_configured();
    }

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/device/code", broker.cfg.trakt_api_base);
    let payload = json!({ "client_id": client_id });
    let resp = match broker
        .http
        .post(&url)
        .header(req_header::ACCEPT, "application/json")
        .header(req_header::CONTENT_TYPE, "application/json")
        .header("trakt-api-version", "2")
        .header("trakt-api-key", client_id.as_str())
        .body(payload.to_string())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("trakt", classify_reqwest_err(&e)),
    };

    if !resp.status().is_success() {
        return broker.upstream_error("trakt", format!("http_{}", resp.status().as_u16()));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("trakt", "response_too_large");
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("trakt", "invalid_json");
    };
    oauth_json(StatusCode::OK, val)
}

#[derive(Deserialize)]
struct DeviceCodeBody {
    device_code: String,
}

async fn trakt_device_token(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), false) {
        return resp;
    }
    let req: DeviceCodeBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let code = req.device_code.trim();
    if code.is_empty() || code.len() > 256 {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_device_code" }),
        );
    }

    let (Some(client_id), Some(client_secret)) = (
        broker.cfg.trakt_client_id.as_deref(),
        broker.cfg.trakt_client_secret.as_ref(),
    ) else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/device/token", broker.cfg.trakt_api_base);
    let payload = json!({
        "code": code,
        "client_id": client_id,
        "client_secret": client_secret.expose_secret(),
    });
    let resp = match broker
        .http
        .post(&url)
        .header(req_header::ACCEPT, "application/json")
        .header(req_header::CONTENT_TYPE, "application/json")
        .header("trakt-api-version", "2")
        .header("trakt-api-key", client_id)
        .body(payload.to_string())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("trakt", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    match status {
        200 => {
            let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
                return broker.upstream_error("trakt", "response_too_large");
            };
            let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
                return broker.upstream_error("trakt", "invalid_json");
            };
            oauth_json(
                StatusCode::OK,
                json!({
                    "status": "authorized",
                    "access_token": v.get("access_token").cloned().unwrap_or(Value::Null),
                    "refresh_token": v.get("refresh_token").cloned().unwrap_or(Value::Null),
                    "expires_in": v.get("expires_in").cloned().unwrap_or(Value::Null),
                    "created_at": v.get("created_at").cloned().unwrap_or(Value::Null),
                    "token_type": v.get("token_type").cloned().unwrap_or(Value::Null),
                    "scope": v.get("scope").cloned().unwrap_or(Value::Null),
                }),
            )
        }
        400 => oauth_json(StatusCode::OK, json!({ "status": "pending" })),
        429 => oauth_json(StatusCode::OK, json!({ "status": "slow_down" })),
        404 | 409 | 410 | 418 => oauth_json(
            StatusCode::OK,
            json!({ "status": "denied_or_expired", "upstream_status": status }),
        ),
        _ => broker.upstream_error("trakt", format!("http_{status}")),
    }
}

#[derive(Deserialize)]
struct RefreshTokenBody {
    refresh_token: String,
}

async fn trakt_refresh(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    let req: RefreshTokenBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let refresh_token = req.refresh_token.trim();
    if refresh_token.is_empty() || refresh_token.len() > 2048 {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_refresh_token" }),
        );
    }

    let Some(client_id) = broker.cfg.trakt_client_id.as_deref() else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/token", broker.cfg.trakt_api_base);
    let redirect_uri = format!("{}/oauth/trakt/callback", broker.cfg.public_base_url);
    let mut payload = serde_json::Map::new();
    payload.insert("refresh_token".to_string(), json!(refresh_token));
    payload.insert("client_id".to_string(), json!(client_id));
    if let Some(secret) = broker
        .cfg
        .trakt_client_secret
        .as_ref()
        .map(|s| s.expose_secret().trim())
        .filter(|s| !s.is_empty())
    {
        payload.insert("client_secret".to_string(), json!(secret));
    }
    payload.insert("redirect_uri".to_string(), json!(redirect_uri));
    payload.insert("grant_type".to_string(), json!("refresh_token"));
    let resp = match broker
        .http
        .post(&url)
        .header(req_header::ACCEPT, "application/json")
        .header(req_header::CONTENT_TYPE, "application/json")
        .header("trakt-api-version", "2")
        .header("trakt-api-key", client_id)
        .body(Value::Object(payload).to_string())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("trakt", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    if status == 400 || status == 401 {
        return oauth_json(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "refresh_failed" }),
        );
    }
    if status != 200 {
        return broker.upstream_error("trakt", format!("http_{status}"));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("trakt", "response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("trakt", "invalid_json");
    };
    oauth_json(
        StatusCode::OK,
        json!({
            "access_token": v.get("access_token").cloned().unwrap_or(Value::Null),
            "refresh_token": v.get("refresh_token").cloned().unwrap_or(Value::Null),
            "expires_in": v.get("expires_in").cloned().unwrap_or(Value::Null),
            "created_at": v.get("created_at").cloned().unwrap_or(Value::Null),
            "token_type": v.get("token_type").cloned().unwrap_or(Value::Null),
            "scope": v.get("scope").cloned().unwrap_or(Value::Null),
        }),
    )
}

// ---------------------------------------------------------------------------
// TMDB v4 User Auth
// ---------------------------------------------------------------------------

async fn tmdb_start(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    if let Err(resp) = reject_oversized_empty_body(&headers, body).await {
        return resp;
    }
    let Some(ref read_token) = broker.cfg.tmdb_v4_read_token else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/auth/request_token", broker.cfg.tmdb_v4_api_base);
    let redirect_to = format!("{}/oauth/tmdb/done", broker.cfg.public_base_url);
    let payload = json!({ "redirect_to": redirect_to });
    let resp = match broker
        .http
        .post(&url)
        .bearer_auth(read_token.expose_secret())
        .header(req_header::ACCEPT, "application/json")
        .header(req_header::CONTENT_TYPE, "application/json")
        .body(payload.to_string())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("tmdb", classify_reqwest_err(&e)),
    };

    if !resp.status().is_success() {
        return broker.upstream_error("tmdb", format!("http_{}", resp.status().as_u16()));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("tmdb", "response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("tmdb", "invalid_json");
    };
    let Some(token) = v
        .get("request_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return broker.upstream_error("tmdb", "missing_request_token");
    };

    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("request_token", token);
    let authorize_url = format!("{}/auth/access?{}", broker.cfg.tmdb_auth_base, ser.finish());

    oauth_json(
        StatusCode::OK,
        json!({
            "request_token": token,
            "authorize_url": authorize_url,
            "expires_in": 900,
            "interval": 3,
        }),
    )
}

async fn tmdb_done(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response<Body> {
    if !broker.check_poll_rate(&headers, peer.map(|Extension(c)| c.0)) {
        return oauth_rate_limited(2);
    }
    oauth_html(StatusCode::OK, HTML_TMDB_DONE)
}

#[derive(Deserialize)]
struct TmdbPollBody {
    request_token: String,
}

async fn tmdb_poll(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), false) {
        return resp;
    }
    let req: TmdbPollBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let request_token = req.request_token.trim();
    if request_token.is_empty() || request_token.len() > 2048 {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_request_token" }),
        );
    }
    let Some(ref read_token) = broker.cfg.tmdb_v4_read_token else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/auth/access_token", broker.cfg.tmdb_v4_api_base);
    let payload = json!({ "request_token": request_token });
    let resp = match broker
        .http
        .post(&url)
        .bearer_auth(read_token.expose_secret())
        .header(req_header::ACCEPT, "application/json")
        .header(req_header::CONTENT_TYPE, "application/json")
        .body(payload.to_string())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("tmdb", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    let bytes = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES)
        .await
        .unwrap_or_default();
    let parsed = serde_json::from_slice::<Value>(&bytes).ok();

    if status == 200
        && let Some(ref v) = parsed
        && v.get("success").and_then(Value::as_bool) == Some(true)
        && let Some(access_token) = v.get("access_token").and_then(Value::as_str)
    {
        return oauth_json(
            StatusCode::OK,
            json!({
                "status": "authorized",
                "access_token": access_token,
                "account_id": v.get("account_id").cloned().unwrap_or(Value::Null),
            }),
        );
    }

    if status == 422 || status == 401 {
        let is_pending = parsed.as_ref().is_some_and(|v| {
            let code = v.get("status_code").and_then(Value::as_i64);
            let msg = v
                .get("status_message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            code == Some(33)
                || msg.contains("not been approved")
                || msg.contains("unapproved")
                || msg.contains("pending")
        });
        if is_pending {
            return oauth_json(StatusCode::OK, json!({ "status": "pending" }));
        }
        return oauth_json(StatusCode::OK, json!({ "status": "expired" }));
    }

    if status == 400 || status == 404 {
        return oauth_json(StatusCode::OK, json!({ "status": "expired" }));
    }

    broker.upstream_error("tmdb", format!("http_{status}"))
}

// ---------------------------------------------------------------------------
// Simkl (Stateless Native PIN Flow)
// ---------------------------------------------------------------------------

async fn simkl_pin_start(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    if let Err(resp) = reject_oversized_empty_body(&headers, body).await {
        return resp;
    }
    let Some(ref client_id) = broker.cfg.simkl_client_id else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/pin", broker.cfg.simkl_api_base);
    let resp = match broker
        .http
        .get(&url)
        .query(&[("client_id", client_id.as_str())])
        .header(req_header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("simkl", classify_reqwest_err(&e)),
    };

    if !resp.status().is_success() {
        return broker.upstream_error("simkl", format!("http_{}", resp.status().as_u16()));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("simkl", "response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("simkl", "invalid_json");
    };
    oauth_json(
        StatusCode::OK,
        json!({
            "user_code": v.get("user_code").cloned().unwrap_or(Value::Null),
            "verification_url": v.get("verification_url").cloned().unwrap_or(Value::Null),
            "expires_in": v.get("expires_in").cloned().unwrap_or(Value::Null),
            "interval": v.get("interval").cloned().unwrap_or(Value::Null),
        }),
    )
}

async fn simkl_done(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response<Body> {
    if !broker.check_poll_rate(&headers, peer.map(|Extension(c)| c.0)) {
        return oauth_rate_limited(2);
    }
    oauth_html(StatusCode::OK, HTML_SIMKL_DONE)
}

#[derive(Deserialize)]
struct SimklPollBody {
    user_code: String,
}

async fn simkl_pin_poll(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), false) {
        return resp;
    }
    let req: SimklPollBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let user_code = req.user_code.trim();
    if !(3..=32).contains(&user_code.len())
        || !user_code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_user_code" }),
        );
    }
    let Some(ref client_id) = broker.cfg.simkl_client_id else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/pin/{user_code}", broker.cfg.simkl_api_base);
    let resp = match broker
        .http
        .get(&url)
        .query(&[("client_id", client_id.as_str())])
        .header(req_header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("simkl", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    if status != 200 && status != 400 && status != 404 {
        return broker.upstream_error("simkl", format!("http_{status}"));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("simkl", "response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return oauth_json(StatusCode::OK, json!({ "status": "expired" }));
    };

    let result = v.get("result").and_then(Value::as_str).unwrap_or("");
    if result == "OK"
        && let Some(token) = v
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        return oauth_json(
            StatusCode::OK,
            json!({ "status": "authorized", "access_token": token }),
        );
    }
    if result == "KO" && v.get("message").and_then(Value::as_str) == Some("Authorization pending") {
        return oauth_json(StatusCode::OK, json!({ "status": "pending" }));
    }
    oauth_json(StatusCode::OK, json!({ "status": "expired" }))
}

// ---------------------------------------------------------------------------
// MDBList (Stateless Device Code + Refresh)
// ---------------------------------------------------------------------------

async fn mdblist_device_code(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    if let Err(resp) = reject_oversized_empty_body(&headers, body).await {
        return resp;
    }
    let Some(client_id) = broker.cfg.mdblist_client_id.as_deref() else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/device-authorization/", broker.cfg.mdblist_base);
    let form_body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("client_id", client_id);
        form.append_pair("scope", "write");
        if let Some(secret) = broker
            .cfg
            .mdblist_client_secret
            .as_ref()
            .map(|s| s.expose_secret().trim())
            .filter(|s| !s.is_empty())
        {
            form.append_pair("client_secret", secret);
        }
        form.finish()
    };
    let resp = match broker
        .http
        .post(&url)
        .header(req_header::ACCEPT, "application/json")
        .header(
            req_header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("mdblist", classify_reqwest_err(&e)),
    };
    if !resp.status().is_success() {
        return broker.upstream_error("mdblist", format!("http_{}", resp.status().as_u16()));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("mdblist", "response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("mdblist", "invalid_json");
    };
    oauth_json(StatusCode::OK, v)
}

async fn mdblist_device_token(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), false) {
        return resp;
    }
    let req: DeviceCodeBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let code = req.device_code.trim();
    if code.is_empty() || code.len() > 256 {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_device_code" }),
        );
    }
    let Some(client_id) = broker.cfg.mdblist_client_id.as_deref() else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/token/", broker.cfg.mdblist_base);
    let form_body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "urn:ietf:params:oauth:grant-type:device_code");
        form.append_pair("device_code", code);
        form.append_pair("client_id", client_id);
        if let Some(secret) = broker
            .cfg
            .mdblist_client_secret
            .as_ref()
            .map(|s| s.expose_secret().trim())
            .filter(|s| !s.is_empty())
        {
            form.append_pair("client_secret", secret);
        }
        form.finish()
    };
    let resp = match broker
        .http
        .post(&url)
        .header(req_header::ACCEPT, "application/json")
        .header(
            req_header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("mdblist", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    let bytes = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES)
        .await
        .unwrap_or_default();
    let parsed = serde_json::from_slice::<Value>(&bytes).ok();

    if status == 200
        && let Some(ref v) = parsed
        && let Some(access_token) = v.get("access_token").and_then(Value::as_str)
    {
        let mut out = serde_json::Map::new();
        out.insert("status".to_string(), json!("authorized"));
        out.insert("access_token".to_string(), json!(access_token));
        if let Some(rt) = v.get("refresh_token")
            && !rt.is_null()
        {
            out.insert("refresh_token".to_string(), rt.clone());
        }
        if let Some(exp) = v.get("expires_in")
            && !exp.is_null()
        {
            out.insert("expires_in".to_string(), exp.clone());
        }
        return oauth_json(StatusCode::OK, Value::Object(out));
    }

    if status == 429 {
        return oauth_json(StatusCode::OK, json!({ "status": "slow_down" }));
    }
    let err_code = parsed
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match err_code {
        "authorization_pending" => oauth_json(StatusCode::OK, json!({ "status": "pending" })),
        "slow_down" => oauth_json(StatusCode::OK, json!({ "status": "slow_down" })),
        "access_denied" | "expired_token" => {
            oauth_json(StatusCode::OK, json!({ "status": "denied_or_expired" }))
        }
        _ if (400..500).contains(&status) => {
            oauth_json(StatusCode::OK, json!({ "status": "denied_or_expired" }))
        }
        _ => broker.upstream_error("mdblist", format!("http_{status}")),
    }
}

async fn mdblist_refresh(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    let req: RefreshTokenBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let refresh_token = req.refresh_token.trim();
    if refresh_token.is_empty() || refresh_token.len() > 2048 {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_refresh_token" }),
        );
    }
    let Some(client_id) = broker.cfg.mdblist_client_id.as_deref() else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/oauth/token/", broker.cfg.mdblist_base);
    let form_body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "refresh_token");
        form.append_pair("refresh_token", refresh_token);
        form.append_pair("client_id", client_id);
        if let Some(secret) = broker
            .cfg
            .mdblist_client_secret
            .as_ref()
            .map(|s| s.expose_secret().trim())
            .filter(|s| !s.is_empty())
        {
            form.append_pair("client_secret", secret);
        }
        form.finish()
    };
    let resp = match broker
        .http
        .post(&url)
        .header(req_header::ACCEPT, "application/json")
        .header(
            req_header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("mdblist", classify_reqwest_err(&e)),
    };
    let status = resp.status().as_u16();
    if status == 400 || status == 401 {
        return oauth_json(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "refresh_failed" }),
        );
    }
    if status != 200 {
        return broker.upstream_error("mdblist", format!("http_{status}"));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("mdblist", "response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("mdblist", "invalid_json");
    };
    oauth_json(StatusCode::OK, v)
}

// ---------------------------------------------------------------------------
// AniList & MyAnimeList (Short-TTL In-Memory Callback + Atomic One-Time Poll)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum SessionProvider {
    Trakt,
    Anilist,
    Mal,
}

impl SessionProvider {
    fn as_str(self) -> &'static str {
        match self {
            Self::Trakt => "trakt",
            Self::Anilist => "anilist",
            Self::Mal => "mal",
        }
    }
}

async fn trakt_start(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_start(broker, SessionProvider::Trakt, peer, headers, body).await
}

async fn anilist_start(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_start(broker, SessionProvider::Anilist, peer, headers, body).await
}

async fn mal_start(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_start(broker, SessionProvider::Mal, peer, headers, body).await
}

async fn session_start(
    broker: OAuthBroker,
    provider: SessionProvider,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    if let Err(resp) = reject_oversized_empty_body(&headers, body).await {
        return resp;
    }

    let client_id = match provider {
        SessionProvider::Trakt => {
            if !broker.trakt_configured() {
                return provider_not_configured();
            }
            broker.cfg.trakt_client_id.as_deref().unwrap()
        }
        SessionProvider::Anilist => {
            if !broker.anilist_configured() {
                return provider_not_configured();
            }
            broker.cfg.anilist_client_id.as_deref().unwrap()
        }
        SessionProvider::Mal => {
            if !broker.mal_configured() {
                return provider_not_configured();
            }
            broker.cfg.mal_client_id.as_deref().unwrap()
        }
    };

    let Ok(state_token) = random_base64url(32) else {
        return oauth_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "entropy_error" }),
        );
    };
    let Ok(poll_secret) = random_base64url(32) else {
        return oauth_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "entropy_error" }),
        );
    };
    let code_verifier = match provider {
        SessionProvider::Trakt | SessionProvider::Mal => match random_pkce_verifier(64) {
            Ok(v) => Some(v),
            Err(_) => {
                return oauth_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": "entropy_error" }),
                );
            }
        },
        SessionProvider::Anilist => None,
    };

    let poll_secret_hash = sha256_bytes(poll_secret.as_bytes());
    let key = format!("oauth:{}:{state_token}", provider.as_str());
    let now = Instant::now();

    {
        let mut map = broker.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_OAUTH_SESSIONS {
            map.retain(|_, s| s.expires_at > now);
            if map.len() >= MAX_OAUTH_SESSIONS {
                return oauth_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "session_store_full" }),
                );
            }
        }
        map.insert(
            key,
            OAuthSession {
                poll_secret_hash,
                state: SessionState::Pending {
                    code_verifier: code_verifier.clone().map(SecretString::from),
                },
                expires_at: now + OAUTH_PENDING_TTL,
            },
        );
    }
    Metrics::inc(&broker.metrics.oauth.sessions_started_total);

    let redirect_uri = format!(
        "{}/oauth/{}/callback",
        broker.cfg.public_base_url,
        provider.as_str()
    );
    let mut ser = form_urlencoded::Serializer::new(String::new());
    let authorize_url = match provider {
        SessionProvider::Trakt => {
            let verifier = code_verifier.as_deref().unwrap_or("");
            let challenge = URL_SAFE_NO_PAD.encode(sha256_bytes(verifier.as_bytes()));
            ser.append_pair("response_type", "code");
            ser.append_pair("client_id", client_id);
            ser.append_pair("redirect_uri", &redirect_uri);
            ser.append_pair("state", &state_token);
            ser.append_pair("code_challenge", &challenge);
            ser.append_pair("code_challenge_method", "S256");
            format!(
                "{}/oauth/authorize?{}",
                broker.cfg.trakt_auth_base,
                ser.finish()
            )
        }
        SessionProvider::Anilist => {
            ser.append_pair("client_id", client_id);
            ser.append_pair("redirect_uri", &redirect_uri);
            ser.append_pair("response_type", "code");
            ser.append_pair("state", &state_token);
            format!(
                "{}/api/v2/oauth/authorize?{}",
                broker.cfg.anilist_base,
                ser.finish()
            )
        }
        SessionProvider::Mal => {
            let verifier = code_verifier.as_deref().unwrap_or("");
            ser.append_pair("response_type", "code");
            ser.append_pair("client_id", client_id);
            ser.append_pair("redirect_uri", &redirect_uri);
            ser.append_pair("state", &state_token);
            // MyAnimeList ONLY supports `plain` PKCE (`code_challenge == code_verifier`).
            ser.append_pair("code_challenge", verifier);
            ser.append_pair("code_challenge_method", "plain");
            format!(
                "{}/v1/oauth2/authorize?{}",
                broker.cfg.mal_base,
                ser.finish()
            )
        }
    };

    oauth_json(
        StatusCode::OK,
        json!({
            "state": state_token,
            "poll_secret": poll_secret,
            "authorize_url": authorize_url,
            "expires_in": OAUTH_PENDING_TTL.as_secs(),
            "interval": 3,
        }),
    )
}

async fn trakt_callback(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    session_callback(broker, SessionProvider::Trakt, peer, headers, raw_query).await
}

async fn anilist_callback(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    session_callback(broker, SessionProvider::Anilist, peer, headers, raw_query).await
}

async fn mal_callback(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    session_callback(broker, SessionProvider::Mal, peer, headers, raw_query).await
}

async fn session_callback(
    broker: OAuthBroker,
    provider: SessionProvider,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    raw_query: Option<String>,
) -> Response<Body> {
    if !broker.check_poll_rate(&headers, peer.map(|Extension(c)| c.0)) {
        return oauth_rate_limited(2);
    }

    let mut state_param: Option<String> = None;
    let mut code_param: Option<String> = None;
    let mut error_param: Option<String> = None;

    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            match k.as_ref() {
                "state" => state_param = Some(v.into_owned()),
                "code" => code_param = Some(v.into_owned()),
                "error" => error_param = Some(v.into_owned()),
                _ => {}
            }
        }
    }

    let Some(state_val) = state_param.filter(|s| is_valid_state_token(s)) else {
        return oauth_html(StatusCode::BAD_REQUEST, HTML_OAUTH_ERROR);
    };
    let key = format!("oauth:{}:{state_val}", provider.as_str());
    let now = Instant::now();

    // Atomically validate session and transition `Pending -> Denied` (on error) or
    // `Pending -> Exchanging` under a single mutex lock so concurrent/duplicate browser
    // callbacks cannot race or wipe out a completed `Authorized` session.
    let (poll_secret_hash, code_verifier, auth_code) = {
        let mut map = broker.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let Some(sess) = map.get_mut(&key) else {
            return oauth_html(StatusCode::BAD_REQUEST, HTML_OAUTH_ERROR);
        };
        if sess.expires_at <= now {
            map.remove(&key);
            return oauth_html(StatusCode::BAD_REQUEST, HTML_OAUTH_ERROR);
        }
        if !matches!(sess.state, SessionState::Pending { .. }) {
            return oauth_html(StatusCode::BAD_REQUEST, HTML_OAUTH_ERROR);
        }

        if error_param.is_some() {
            sess.state = SessionState::Denied;
            sess.expires_at = Instant::now() + OAUTH_COMPLETED_TTL;
            return oauth_html(StatusCode::OK, HTML_OAUTH_DENIED);
        }

        let Some(auth_code) = code_param.filter(|c| !c.trim().is_empty() && c.len() <= 2048) else {
            return oauth_html(StatusCode::BAD_REQUEST, HTML_OAUTH_ERROR);
        };

        let prev = std::mem::replace(&mut sess.state, SessionState::Exchanging);
        let verifier = match prev {
            SessionState::Pending { code_verifier } => code_verifier,
            _ => unreachable!(),
        };
        (sess.poll_secret_hash, verifier, auth_code)
    };

    let remove_if_exchanging = |broker: &OAuthBroker, key: &str| {
        let mut map = broker.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if map
            .get(key)
            .is_some_and(|s| matches!(s.state, SessionState::Exchanging))
        {
            map.remove(key);
        }
    };

    let Ok(_permit) = broker.acquire_upstream_permit().await else {
        remove_if_exchanging(&broker, &key);
        return oauth_html(StatusCode::SERVICE_UNAVAILABLE, HTML_OAUTH_ERROR);
    };

    let redirect_uri = format!(
        "{}/oauth/{}/callback",
        broker.cfg.public_base_url,
        provider.as_str()
    );

    let exchange_resp = match provider {
        SessionProvider::Trakt => {
            let Some(client_id) = broker.cfg.trakt_client_id.as_deref() else {
                remove_if_exchanging(&broker, &key);
                return oauth_html(StatusCode::SERVICE_UNAVAILABLE, HTML_OAUTH_ERROR);
            };
            let url = format!("{}/oauth/token", broker.cfg.trakt_api_base);
            let mut payload = serde_json::Map::new();
            payload.insert("code".to_string(), json!(auth_code));
            payload.insert("client_id".to_string(), json!(client_id));
            if let Some(secret) = broker
                .cfg
                .trakt_client_secret
                .as_ref()
                .map(|s| s.expose_secret().trim())
                .filter(|s| !s.is_empty())
            {
                payload.insert("client_secret".to_string(), json!(secret));
            }
            payload.insert("redirect_uri".to_string(), json!(redirect_uri));
            payload.insert("grant_type".to_string(), json!("authorization_code"));
            if let Some(ref verifier) = code_verifier {
                payload.insert("code_verifier".to_string(), json!(verifier.expose_secret()));
            }
            broker
                .http
                .post(&url)
                .header(req_header::ACCEPT, "application/json")
                .header(req_header::CONTENT_TYPE, "application/json")
                .header("trakt-api-version", "2")
                .header("trakt-api-key", client_id)
                .body(Value::Object(payload).to_string())
                .send()
                .await
        }
        SessionProvider::Anilist => {
            let (Some(client_id), Some(client_secret)) = (
                broker.cfg.anilist_client_id.as_deref(),
                broker.cfg.anilist_client_secret.as_ref(),
            ) else {
                remove_if_exchanging(&broker, &key);
                return oauth_html(StatusCode::SERVICE_UNAVAILABLE, HTML_OAUTH_ERROR);
            };
            let url = format!("{}/api/v2/oauth/token", broker.cfg.anilist_base);
            let payload = json!({
                "grant_type": "authorization_code",
                "client_id": client_id,
                "client_secret": client_secret.expose_secret(),
                "redirect_uri": redirect_uri,
                "code": auth_code,
            });
            broker
                .http
                .post(&url)
                .header(req_header::ACCEPT, "application/json")
                .header(req_header::CONTENT_TYPE, "application/json")
                .body(payload.to_string())
                .send()
                .await
        }
        SessionProvider::Mal => {
            let (Some(client_id), Some(client_secret)) = (
                broker.cfg.mal_client_id.as_deref(),
                broker.cfg.mal_client_secret.as_ref(),
            ) else {
                remove_if_exchanging(&broker, &key);
                return oauth_html(StatusCode::SERVICE_UNAVAILABLE, HTML_OAUTH_ERROR);
            };
            let url = format!("{}/v1/oauth2/token", broker.cfg.mal_base);
            let form_body = {
                let mut form = form_urlencoded::Serializer::new(String::new());
                form.append_pair("grant_type", "authorization_code");
                form.append_pair("client_id", client_id);
                form.append_pair("client_secret", client_secret.expose_secret());
                form.append_pair("redirect_uri", &redirect_uri);
                form.append_pair("code", &auth_code);
                if let Some(ref verifier) = code_verifier {
                    form.append_pair("code_verifier", verifier.expose_secret());
                }
                form.finish()
            };
            broker
                .http
                .post(&url)
                .header(req_header::ACCEPT, "application/json")
                .header(
                    req_header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(form_body)
                .send()
                .await
        }
    };

    let resp = match exchange_resp {
        Ok(r) => r,
        Err(e) => {
            Metrics::inc(&broker.metrics.oauth.upstream_errors_total);
            warn!(
                provider = provider.as_str(),
                reason = classify_reqwest_err(&e),
                "OAuth code exchange request failed"
            );
            remove_if_exchanging(&broker, &key);
            return oauth_html(StatusCode::BAD_GATEWAY, HTML_OAUTH_ERROR);
        }
    };

    if !resp.status().is_success() {
        Metrics::inc(&broker.metrics.oauth.upstream_errors_total);
        warn!(
            provider = provider.as_str(),
            status = resp.status().as_u16(),
            "OAuth code exchange returned non-success status"
        );
        remove_if_exchanging(&broker, &key);
        return oauth_html(StatusCode::BAD_GATEWAY, HTML_OAUTH_ERROR);
    }

    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        Metrics::inc(&broker.metrics.oauth.upstream_errors_total);
        remove_if_exchanging(&broker, &key);
        return oauth_html(StatusCode::BAD_GATEWAY, HTML_OAUTH_ERROR);
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        Metrics::inc(&broker.metrics.oauth.upstream_errors_total);
        remove_if_exchanging(&broker, &key);
        return oauth_html(StatusCode::BAD_GATEWAY, HTML_OAUTH_ERROR);
    };

    let Some(access_token) = v
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        Metrics::inc(&broker.metrics.oauth.upstream_errors_total);
        remove_if_exchanging(&broker, &key);
        return oauth_html(StatusCode::BAD_GATEWAY, HTML_OAUTH_ERROR);
    };

    let refresh_token = v
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| SecretString::from(s.to_string()));
    let expires_in = v.get("expires_in").and_then(Value::as_u64);
    let created_at = v.get("created_at").and_then(Value::as_u64);
    let token_type = v
        .get("token_type")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| Some("Bearer".to_string()));

    {
        let mut map = broker.sessions.lock().unwrap_or_else(|p| p.into_inner());
        map.insert(
            key,
            OAuthSession {
                poll_secret_hash,
                state: SessionState::Authorized {
                    access_token: SecretString::from(access_token),
                    refresh_token,
                    expires_in,
                    created_at,
                    token_type,
                },
                expires_at: Instant::now() + OAUTH_COMPLETED_TTL,
            },
        );
    }
    Metrics::inc(&broker.metrics.oauth.sessions_authorized_total);

    oauth_html(StatusCode::OK, HTML_OAUTH_CONNECTED)
}

#[derive(Deserialize)]
struct SessionPollBody {
    state: String,
    poll_secret: String,
}

async fn trakt_poll(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_poll(broker, SessionProvider::Trakt, peer, headers, body).await
}

async fn anilist_poll(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_poll(broker, SessionProvider::Anilist, peer, headers, body).await
}

async fn mal_poll(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_poll(broker, SessionProvider::Mal, peer, headers, body).await
}

async fn session_poll(
    broker: OAuthBroker,
    provider: SessionProvider,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), false) {
        return resp;
    }
    let configured = match provider {
        SessionProvider::Trakt => broker.trakt_configured(),
        SessionProvider::Anilist => broker.anilist_configured(),
        SessionProvider::Mal => broker.mal_configured(),
    };
    if !configured {
        return provider_not_configured();
    }

    let req: SessionPollBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !is_valid_state_token(&req.state)
        || req.poll_secret.is_empty()
        || req.poll_secret.len() > 256
    {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_poll_request" }),
        );
    }

    let key = format!("oauth:{}:{}", provider.as_str(), req.state);
    let provided_hash = sha256_bytes(req.poll_secret.as_bytes());
    let now = Instant::now();

    // Single atomic lock: verify secret, then immediately delete on authorized/denied (one-time delivery).
    let mut map = broker.sessions.lock().unwrap_or_else(|p| p.into_inner());
    let Some(sess) = map.get(&key) else {
        return oauth_json(StatusCode::OK, json!({ "status": "expired" }));
    };
    if sess.expires_at <= now {
        map.remove(&key);
        return oauth_json(StatusCode::OK, json!({ "status": "expired" }));
    }
    if !constant_time_eq(&provided_hash, &sess.poll_secret_hash) {
        return oauth_json(
            StatusCode::FORBIDDEN,
            json!({ "error": "invalid_poll_secret" }),
        );
    }

    match sess.state {
        SessionState::Pending { .. } | SessionState::Exchanging => {
            oauth_json(StatusCode::OK, json!({ "status": "pending" }))
        }
        SessionState::Denied => {
            map.remove(&key);
            oauth_json(StatusCode::OK, json!({ "status": "denied" }))
        }
        SessionState::Authorized { .. } => {
            let Some(removed) = map.remove(&key) else {
                return oauth_json(StatusCode::OK, json!({ "status": "expired" }));
            };
            match removed.state {
                SessionState::Authorized {
                    access_token,
                    refresh_token,
                    expires_in,
                    created_at,
                    token_type,
                } => match provider {
                    SessionProvider::Trakt => oauth_json(
                        StatusCode::OK,
                        json!({
                            "status": "authorized",
                            "access_token": access_token.expose_secret(),
                            "refresh_token": refresh_token.as_ref().map(ExposeSecret::expose_secret),
                            "expires_in": expires_in,
                            "created_at": created_at,
                            "client_id": broker.cfg.trakt_client_id,
                        }),
                    ),
                    SessionProvider::Anilist | SessionProvider::Mal => oauth_json(
                        StatusCode::OK,
                        json!({
                            "status": "authorized",
                            "access_token": access_token.expose_secret(),
                            "refresh_token": refresh_token.as_ref().map(ExposeSecret::expose_secret),
                            "expires_in": expires_in,
                            "token_type": token_type,
                        }),
                    ),
                },
                _ => oauth_json(StatusCode::OK, json!({ "status": "expired" })),
            }
        }
    }
}

async fn mal_refresh(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = broker.guard_api_request(&headers, peer.map(|Extension(c)| c.0), true) {
        return resp;
    }
    let req: RefreshTokenBody = match parse_json_body(&headers, body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let refresh_token = req.refresh_token.trim();
    if refresh_token.is_empty() || refresh_token.len() > 2048 {
        return oauth_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_refresh_token" }),
        );
    }
    let (Some(client_id), Some(client_secret)) = (
        broker.cfg.mal_client_id.as_deref(),
        broker.cfg.mal_client_secret.as_ref(),
    ) else {
        return provider_not_configured();
    };

    let _permit = match broker.acquire_upstream_permit().await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let url = format!("{}/v1/oauth2/token", broker.cfg.mal_base);
    let form_body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "refresh_token");
        form.append_pair("client_id", client_id);
        form.append_pair("client_secret", client_secret.expose_secret());
        form.append_pair("refresh_token", refresh_token);
        form.finish()
    };

    let resp = match broker
        .http
        .post(&url)
        .header(req_header::ACCEPT, "application/json")
        .header(
            req_header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("mal", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    if status == 400 || status == 401 {
        return oauth_json(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "refresh_failed" }),
        );
    }
    if status != 200 {
        return broker.upstream_error("mal", format!("http_{status}"));
    }
    let Ok(bytes) = read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await else {
        return broker.upstream_error("mal", "response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("mal", "invalid_json");
    };
    oauth_json(
        StatusCode::OK,
        json!({
            "access_token": v.get("access_token").cloned().unwrap_or(Value::Null),
            "refresh_token": v.get("refresh_token").cloned().unwrap_or(Value::Null),
            "expires_in": v.get("expires_in").cloned().unwrap_or(Value::Null),
            "token_type": v.get("token_type").cloned().unwrap_or(Value::Null),
        }),
    )
}

// ---------------------------------------------------------------------------
// Helpers: Security Headers, Body Bounds, Crypto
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

fn oauth_json(status: StatusCode, body: Value) -> Response<Body> {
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

fn oauth_html(status: StatusCode, html: &'static str) -> Response<Body> {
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
    apply_oauth_security_headers(headers);
    resp
}

fn provider_not_configured() -> Response<Body> {
    oauth_json(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({ "error": "provider_not_configured" }),
    )
}

fn classify_reqwest_err(e: &reqwest::Error) -> &'static str {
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

fn oauth_rate_limited(retry_after_secs: u64) -> Response<Body> {
    let mut resp = oauth_json(
        StatusCode::TOO_MANY_REQUESTS,
        json!({ "error": "rate_limited" }),
    );
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

async fn reject_oversized_empty_body(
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

async fn parse_json_body<T: DeserializeOwned>(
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

fn random_base64url(num_bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG failure: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn random_pkce_verifier(len: usize) -> Result<String> {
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

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(input));
    out
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_state_token(s: &str) -> bool {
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
