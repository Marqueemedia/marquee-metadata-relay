use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, Response, StatusCode};
use reqwest::header as req_header;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::upstream::read_bounded_bytes;

use super::{
    MAX_OAUTH_RESP_BYTES, OAuthBroker, classify_reqwest_err, oauth_html, oauth_json,
    oauth_rate_limited, parse_json_body, provider_not_configured, reject_oversized_empty_body,
};

const HTML_SIMKL_DONE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Simkl Connected</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eef1f6;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border-radius:12px;background:#171a21;border:1px solid #262b36;text-align:center}h1{font-size:1.25rem;margin:0 0 10px}p{margin:0;color:#aab2c0;line-height:1.5}</style></head><body><main><h1>Simkl Account Connected</h1><p>Connected to Marquee &mdash; you can close this tab and return to Marquee.</p></main></body></html>"#;

#[derive(Deserialize)]
struct SimklPollBody {
    user_code: String,
}

pub(super) async fn simkl_pin_start(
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
    let v = match broker.parse_oauth_json("simkl", resp).await {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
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

pub(super) async fn simkl_done(
    State(broker): State<OAuthBroker>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response<Body> {
    if !broker.check_poll_rate(&headers, peer.map(|Extension(c)| c.0)) {
        return oauth_rate_limited(2);
    }
    oauth_html(StatusCode::OK, HTML_SIMKL_DONE)
}

pub(super) async fn simkl_pin_poll(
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
