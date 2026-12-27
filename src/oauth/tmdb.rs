use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, Response, StatusCode};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::upstream::read_bounded_bytes;

use super::{
    MAX_OAUTH_RESP_BYTES, OAuthBroker, classify_reqwest_err, oauth_html, oauth_json,
    oauth_rate_limited, parse_json_body, provider_not_configured, reject_oversized_empty_body,
};

const HTML_TMDB_DONE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TMDB Connected</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>TMDB Account Approved</h1><p>TMDB account approved &mdash; you can close this tab and return to Marquee.</p></main></body></html>"#;

#[derive(Deserialize)]
struct TmdbPollBody {
    request_token: String,
}

pub(super) async fn tmdb_start(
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
        .post_json(&url, &payload, &[], Some(read_token.expose_secret()))
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("tmdb", classify_reqwest_err(&e)),
    };

    if !resp.status().is_success() {
        return broker.upstream_error("tmdb", format!("http_{}", resp.status().as_u16()));
    }
    let v = match broker.parse_oauth_json("tmdb", resp).await {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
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

pub(super) async fn tmdb_done(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response<Body> {
    if !broker.check_poll_rate(&headers, peer.map(|Extension(c)| c.0)) {
        return oauth_rate_limited(2);
    }
    oauth_html(StatusCode::OK, HTML_TMDB_DONE)
}

pub(super) async fn tmdb_poll(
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
        .post_json(&url, &payload, &[], Some(read_token.expose_secret()))
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("tmdb", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    let bytes = match read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await {
        Ok(b) => b,
        Err(_) => return broker.upstream_error("tmdb", "read_error"),
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("tmdb", "invalid_json");
    };
    let parsed = Some(v);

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
