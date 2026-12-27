use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, RawQuery, State};
use axum::http::{HeaderMap, Response, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;
use url::form_urlencoded;

use crate::metrics::Metrics;
use crate::upstream::read_bounded_bytes;

use super::{
    MAX_OAUTH_REQ_BYTES, MAX_OAUTH_RESP_BYTES, MAX_OAUTH_SESSIONS, OAUTH_COMPLETED_TTL,
    OAUTH_PENDING_TTL, OAuthBroker, RefreshTokenBody, classify_reqwest_err, constant_time_eq,
    is_valid_state_token, oauth_html, oauth_json, oauth_rate_limited, parse_json_body,
    provider_not_configured, random_base64url, random_pkce_verifier, reject_oversized_empty_body,
    sha256_bytes,
};

const HTML_OAUTH_CONNECTED: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connected to Marquee</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Connected to Marquee</h1><p>Connected to Marquee &mdash; you can close this tab and return to Marquee.</p></main></body></html>"#;

const HTML_OAUTH_DENIED: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorization Cancelled</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Authorization Cancelled</h1><p>Authorization cancelled. You can close this tab and return to Marquee.</p></main></body></html>"#;

const HTML_OAUTH_ERROR: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorization Error</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Authorization Failed</h1><p>This authorization session is invalid or has expired. Please start again from Marquee.</p></main></body></html>"#;

pub(super) enum SessionState {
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

pub(super) struct OAuthSession {
    pub(super) poll_secret_hash: [u8; 32],
    pub(super) state: SessionState,
    pub(super) expires_at: Instant,
}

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

#[derive(Deserialize)]
struct SessionPollBody {
    state: String,
    poll_secret: String,
}

pub(super) async fn trakt_start(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_start(broker, SessionProvider::Trakt, peer, headers, body).await
}

pub(super) async fn anilist_start(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_start(broker, SessionProvider::Anilist, peer, headers, body).await
}

pub(super) async fn mal_start(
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

pub(super) async fn trakt_callback(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    session_callback(broker, SessionProvider::Trakt, peer, headers, raw_query).await
}

pub(super) async fn anilist_callback(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    session_callback(broker, SessionProvider::Anilist, peer, headers, raw_query).await
}

pub(super) async fn mal_callback(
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
    if raw_query
        .as_ref()
        .is_some_and(|q| q.len() > MAX_OAUTH_REQ_BYTES)
    {
        return oauth_html(StatusCode::BAD_REQUEST, HTML_OAUTH_ERROR);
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
        // Extend TTL briefly while the upstream code exchange is in flight so cleanup()
        // cannot evict an active session right near the 5-minute expiry boundary.
        sess.expires_at = Instant::now() + Duration::from_secs(30);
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
                .post_json(
                    &url,
                    &Value::Object(payload),
                    &[("trakt-api-version", "2"), ("trakt-api-key", client_id)],
                    None,
                )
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
            broker.post_json(&url, &payload, &[], None).await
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
            let mut pairs = vec![
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("client_secret", client_secret.expose_secret()),
                ("redirect_uri", redirect_uri.as_str()),
                ("code", auth_code.as_str()),
            ];
            if let Some(ref verifier) = code_verifier {
                pairs.push(("code_verifier", verifier.expose_secret()));
            }
            broker.post_form(&url, &pairs).await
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

    let updated = {
        let mut map = broker.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(sess) = map.get_mut(&key)
            && matches!(sess.state, SessionState::Exchanging)
        {
            sess.poll_secret_hash = poll_secret_hash;
            sess.state = SessionState::Authorized {
                access_token: SecretString::from(access_token),
                refresh_token,
                expires_in,
                created_at,
                token_type,
            };
            sess.expires_at = Instant::now() + OAUTH_COMPLETED_TTL;
            true
        } else {
            false
        }
    };
    if !updated {
        return oauth_html(StatusCode::BAD_REQUEST, HTML_OAUTH_ERROR);
    }
    Metrics::inc(&broker.metrics.oauth.sessions_authorized_total);

    oauth_html(StatusCode::OK, HTML_OAUTH_CONNECTED)
}

pub(super) async fn trakt_poll(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_poll(broker, SessionProvider::Trakt, peer, headers, body).await
}

pub(super) async fn anilist_poll(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    session_poll(broker, SessionProvider::Anilist, peer, headers, body).await
}

pub(super) async fn mal_poll(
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

pub(super) async fn mal_refresh(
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
    let pairs = [
        ("grant_type", "refresh_token"),
        ("client_id", client_id),
        ("client_secret", client_secret.expose_secret()),
        ("refresh_token", refresh_token),
    ];
    let resp = match broker.post_form(&url, &pairs).await {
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
    let v = match broker.parse_oauth_json("mal", resp).await {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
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
