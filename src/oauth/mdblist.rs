use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, Response, StatusCode};
use secrecy::ExposeSecret;
use serde_json::{Value, json};

use crate::upstream::read_bounded_bytes;

use super::{
    DeviceCodeBody, MAX_OAUTH_RESP_BYTES, OAuthBroker, RefreshTokenBody, classify_reqwest_err,
    oauth_json, parse_json_body, provider_not_configured, reject_oversized_empty_body,
};

fn optional_secret(broker: &OAuthBroker) -> Option<&str> {
    broker
        .cfg
        .mdblist_client_secret
        .as_ref()
        .map(|s| s.expose_secret().trim())
        .filter(|s| !s.is_empty())
}

pub(super) async fn mdblist_device_code(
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
    let mut pairs = vec![("client_id", client_id), ("scope", "write")];
    if let Some(secret) = optional_secret(&broker) {
        pairs.push(("client_secret", secret));
    }
    let resp = match broker.post_form(&url, &pairs).await {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("mdblist", classify_reqwest_err(&e)),
    };
    if !resp.status().is_success() {
        return broker.upstream_error("mdblist", format!("http_{}", resp.status().as_u16()));
    }
    match broker.parse_oauth_json("mdblist", resp).await {
        Ok(v) => oauth_json(StatusCode::OK, v),
        Err(err_resp) => err_resp,
    }
}

pub(super) async fn mdblist_device_token(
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
    let mut pairs = vec![
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", code),
        ("client_id", client_id),
    ];
    if let Some(secret) = optional_secret(&broker) {
        pairs.push(("client_secret", secret));
    }
    let resp = match broker.post_form(&url, &pairs).await {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("mdblist", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    let bytes = match read_bounded_bytes(resp, MAX_OAUTH_RESP_BYTES).await {
        Ok(b) => b,
        Err(_) => return broker.upstream_error("mdblist", "read_error"),
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return broker.upstream_error("mdblist", "invalid_json");
    };
    let parsed = Some(v);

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

pub(super) async fn mdblist_refresh(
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
    let mut pairs = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client_id),
    ];
    if let Some(secret) = optional_secret(&broker) {
        pairs.push(("client_secret", secret));
    }
    let resp = match broker.post_form(&url, &pairs).await {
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
    match broker.parse_oauth_json("mdblist", resp).await {
        Ok(v) => oauth_json(StatusCode::OK, v),
        Err(err_resp) => err_resp,
    }
}
