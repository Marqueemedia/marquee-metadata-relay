use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, Response, StatusCode};
use secrecy::ExposeSecret;
use serde_json::{Value, json};

use super::{
    DeviceCodeBody, OAuthBroker, RefreshTokenBody, classify_reqwest_err, oauth_json,
    parse_json_body, provider_not_configured, reject_oversized_empty_body,
};

pub(super) async fn trakt_device_code(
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
        .post_json(
            &url,
            &payload,
            &[
                ("trakt-api-version", "2"),
                ("trakt-api-key", client_id.as_str()),
            ],
            None,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("trakt", classify_reqwest_err(&e)),
    };

    if !resp.status().is_success() {
        return broker.upstream_error("trakt", format!("http_{}", resp.status().as_u16()));
    }
    match broker.parse_oauth_json("trakt", resp).await {
        Ok(val) => oauth_json(StatusCode::OK, val),
        Err(err_resp) => err_resp,
    }
}

pub(super) async fn trakt_device_token(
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
        .post_json(
            &url,
            &payload,
            &[("trakt-api-version", "2"), ("trakt-api-key", client_id)],
            None,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return broker.upstream_error("trakt", classify_reqwest_err(&e)),
    };

    let status = resp.status().as_u16();
    match status {
        200 => match broker.parse_oauth_json("trakt", resp).await {
            Ok(v) => oauth_json(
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
            ),
            Err(err_resp) => err_resp,
        },
        400 => oauth_json(StatusCode::OK, json!({ "status": "pending" })),
        429 => oauth_json(StatusCode::OK, json!({ "status": "slow_down" })),
        404 | 409 | 410 | 418 => oauth_json(
            StatusCode::OK,
            json!({ "status": "denied_or_expired", "upstream_status": status }),
        ),
        _ => broker.upstream_error("trakt", format!("http_{status}")),
    }
}

pub(super) async fn trakt_refresh(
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
        .post_json(
            &url,
            &Value::Object(payload),
            &[("trakt-api-version", "2"), ("trakt-api-key", client_id)],
            None,
        )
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
    let v = match broker.parse_oauth_json("trakt", resp).await {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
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
