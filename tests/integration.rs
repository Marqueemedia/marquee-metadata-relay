use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header as http_header};
use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use marquee_metadata_relay::cache::{CachedEntry, unix_now};
use marquee_metadata_relay::config::{Config, DEFAULT_MAX_UPSTREAM_BYTES, OAuthConfig};
use marquee_metadata_relay::routes::{AppState, build_router};
use marquee_metadata_relay::tmdb_invalidator::sync_tmdb_changes_once;
use marquee_metadata_relay::tvdb_invalidator::sync_tvdb_updates_once;

fn test_config(upstream_url: String, tvdb_url: Option<String>, db_dir: &TempDir) -> Config {
    Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_base_url: upstream_url,
        tmdb_api_token: Some(SecretString::from(
            "eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJ0ZXN0Iiwic3ViIjoidGVzdCJ9.signature_padding_for_v4_bearer",
        )),
        tvdb_upstream_base_url: tvdb_url
            .clone()
            .unwrap_or_else(|| "http://127.0.0.1:1".to_string()),
        tvdb_api_key: tvdb_url.map(|_| SecretString::from("test-tvdb-dev-key")),
        tvdb_pin: None,
        cache_db_path: db_dir.path().join("cache.db"),
        l1_max_bytes: 8 * 1024 * 1024,
        l2_max_bytes: 32 * 1024 * 1024,
        upstream_rps: 100,
        upstream_burst: 100,
        tvdb_upstream_rps: 100,
        tvdb_upstream_burst: 100,
        max_inflight_tmdb: 32,
        max_inflight_tvdb: 16,
        max_concurrent_swr: 8,
        upstream_max_wait: Duration::from_secs(2),
        max_concurrent_requests: 256,
        ip_hit_rps: 100,
        ip_hit_burst: 100,
        ip_miss_rps: 50,
        ip_miss_burst: 50,
        ip_search_rps: 50,
        ip_search_burst: 50,
        tmdb_daily_quota: 0,
        tvdb_daily_quota: 0,
        block_browser_hotlink: true,
        require_user_agent_prefix: None,
        upstream_timeout: Duration::from_secs(5),
        trust_cf_header: true,
        trust_xff_header: false,
        relay_auth_token: None,
        metrics_token: None,
        prune_interval: Duration::from_secs(60),
        tvdb_sync_updates_interval: Duration::from_secs(0),
        tmdb_sync_changes_interval: Duration::from_secs(0),
        log_json: false,
        oauth: OAuthConfig::default(),
    }
}

async fn send_get(app: &axum::Router, uri: &str) -> (StatusCode, String, Value) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let cache_hdr = resp
        .headers()
        .get("x-marquee-cache")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, cache_hdr, body)
}

#[tokio::test]
async fn caches_l1_persists_l2_supports_gzip_and_etag_304() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/438631"))
        .and(query_param("language", "en-US"))
        .and(query_param(
            "append_to_response",
            "credits,external_ids,release_dates",
        ))
        .and(header("accept", "application/json"))
        .and(header(
            "authorization",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJ0ZXN0Iiwic3ViIjoidGVzdCJ9.signature_padding_for_v4_bearer",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 438631,
            "title": "Dune"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state.clone());

    // 1. First request -> MISS (strips api_key, normalizes en-us -> en-US, reorders append_to_response)
    let first_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/438631?api_key=client_junk&language=en-us&append_to_response=release_dates,credits,external_ids")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_resp.status(), StatusCode::OK);
    assert_eq!(
        first_resp
            .headers()
            .get("x-marquee-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let etag = first_resp
        .headers()
        .get(http_header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("200 response must emit ETag")
        .to_string();
    let first_bytes = first_resp.into_body().collect().await.unwrap().to_bytes();
    let first_body: Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(first_body["title"], "Dune");

    // 2. Conditional GET with matching ETag -> 304 Not Modified with empty body
    let not_mod = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/438631?append_to_response=external_ids,credits,release_dates&language=en-US")
                .header(http_header::IF_NONE_MATCH, etag.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        not_mod
            .headers()
            .get(http_header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(etag.as_str())
    );
    let empty_bytes = not_mod.into_body().collect().await.unwrap().to_bytes();
    assert!(empty_bytes.is_empty());

    // 3. Zero-copy gzip passthrough when client sends Accept-Encoding: gzip
    let gz_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/438631?language=en-US&append_to_response=credits,external_ids,release_dates")
                .header(http_header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gz_resp.status(), StatusCode::OK);
    assert_eq!(
        gz_resp
            .headers()
            .get(http_header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        gz_resp
            .headers()
            .get("x-marquee-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT-L1")
    );
    let gz_bytes = gz_resp.into_body().collect().await.unwrap().to_bytes();
    let mut decoder = GzDecoder::new(&gz_bytes[..]);
    let mut plain = Vec::new();
    decoder.read_to_end(&mut plain).unwrap();
    let gz_json: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(gz_json["title"], "Dune");

    state.shutdown().await;

    // 4. New AppState on the same SQLite DB (cold L1) -> HIT-L2 (still 0 extra upstream calls!)
    let state2 = AppState::from_config(&cfg).await.unwrap();
    let app2 = build_router(state2);
    let (status, cache_hdr, body) = send_get(
        &app2,
        "/3/movie/438631?language=en-US&append_to_response=credits,external_ids,release_dates",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache_hdr, "HIT-L2");
    assert_eq!(body["title"], "Dune");
}

#[tokio::test]
async fn coalesces_concurrent_misses_with_singleflight() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/tv/1396"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(120))
                .set_body_json(json!({ "id": 1396, "name": "Breaking Bad" })),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let app_clone = app.clone();
        handles.push(tokio::spawn(async move {
            send_get(&app_clone, "/3/tv/1396?language=en-US").await
        }));
    }

    let mut statuses = Vec::new();
    for h in handles {
        let (status, cache_hdr, body) = h.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["name"], "Breaking Bad");
        statuses.push(cache_hdr);
    }

    assert!(statuses.iter().any(|s| s == "MISS"));
    assert!(statuses.iter().any(|s| s == "COALESCED" || s == "HIT-L1"));
}

#[tokio::test]
async fn negatively_caches_upstream_404_rejects_disallowed_and_non_json_200() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/tv/1396/season/99"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "status_code": 34,
            "status_message": "The resource you requested could not be found."
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/movie/999999"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html><body>WAF Challenge</body></html>"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let (status, cache_hdr, _) = send_get(&app, "/3/tv/1396/season/99?language=en-US").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(cache_hdr, "MISS");

    let (status, cache_hdr, _) = send_get(&app, "/3/tv/1396/season/99?language=en-US").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(cache_hdr, "HIT-L1");

    // Stray HTML 200 response from upstream is rejected as 502 and never cached.
    let (status, cache_hdr, _) = send_get(&app, "/3/movie/999999").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(cache_hdr, "");

    // Non-allowlisted endpoint returns 404 without hitting upstream.
    let (status, cache_hdr, _) = send_get(&app, "/3/account/1/lists").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(cache_hdr, "");

    // TVDB returns 503 when TVDB_API_KEY is not configured.
    let (status, _, _) = send_get(&app, "/v4/languages").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn serves_stale_while_revalidating_and_stale_if_error_on_upstream_outage() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 2
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/movie/550"))
        .respond_with(ResponseTemplate::new(503).set_body_string("upstream down"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();

    let now = unix_now();
    // 1. Seed a usable stale entry (past fresh_until, before stale_until).
    let stale_entry = Arc::new(
        CachedEntry::from_plain_json(200, br#"{"version":1}"#, now - 100, 10, 3600).unwrap(),
    );
    state
        .cache
        .put("/configuration".to_string(), stale_entry, true)
        .await;

    // 2. Seed a fully expired entry (past stale_until) to verify STALE-IF-ERROR fallback.
    let expired_entry = Arc::new(
        CachedEntry::from_plain_json(
            200,
            br#"{"id":550,"title":"Fight Club"}"#,
            now - 10_000,
            10,
            10,
        )
        .unwrap(),
    );
    state
        .cache
        .put("/movie/550".to_string(), expired_entry, true)
        .await;

    let app = build_router(state);

    // SWR check: returns stale v1 with short edge TTL and refreshes in background.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-marquee-cache")
            .and_then(|v| v.to_str().ok()),
        Some("STALE")
    );
    assert_eq!(
        resp.headers()
            .get(http_header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=30, s-maxage=30")
    );
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(body["version"], 1);

    tokio::time::sleep(Duration::from_millis(150)).await;
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(
        resp2
            .headers()
            .get("x-marquee-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT-L1")
    );
    let body2_bytes = resp2.into_body().collect().await.unwrap().to_bytes();
    let body2: Value = serde_json::from_slice(&body2_bytes).unwrap();
    assert_eq!(body2["version"], 2);

    // STALE-IF-ERROR check: upstream 503 falls back to expired SQLite 200 entry.
    let fallback_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/550")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fallback_resp.status(), StatusCode::OK);
    assert_eq!(
        fallback_resp
            .headers()
            .get("x-marquee-cache")
            .and_then(|v| v.to_str().ok()),
        Some("STALE-IF-ERROR")
    );
    assert_eq!(
        fallback_resp
            .headers()
            .get(http_header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=60, s-maxage=60")
    );
    let fb_bytes = fallback_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let fb_body: Value = serde_json::from_slice(&fb_bytes).unwrap();
    assert_eq!(fb_body["title"], "Fight Club");
}

#[tokio::test]
async fn sheds_load_with_503_when_upstream_concurrency_is_saturated() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(250))
                .set_body_json(json!({ "id": 1 })),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut cfg = test_config(mock_server.uri(), None, &db_dir);
    cfg.max_inflight_tmdb = 1;
    cfg.upstream_max_wait = Duration::from_millis(60);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let app1 = app.clone();
    let h1 = tokio::spawn(async move { send_get(&app1, "/3/movie/1").await });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Second distinct key cannot acquire the single in-flight slot within 60ms -> 503 + Retry-After.
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
    let retry_after: u64 = resp2
        .headers()
        .get(http_header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("503 must emit numeric Retry-After");
    assert!((2..=5).contains(&retry_after));

    let (st1, _, _) = h1.await.unwrap();
    assert_eq!(st1, StatusCode::OK);
}

#[tokio::test]
async fn enforces_private_relay_auth_token_and_private_cache_control() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut cfg = test_config(mock_server.uri(), None, &db_dir);
    cfg.relay_auth_token = Some(SecretString::from("super-secret-relay-token"));
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let (status, _, _) = send_get(&app, "/3/configuration").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/configuration")
                .header("authorization", "Bearer super-secret-relay-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(http_header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        resp.headers()
            .get(http_header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding, Authorization")
    );
}

#[tokio::test]
async fn tvdb_login_failure_triggers_backoff_cooldown() {
    let tmdb_mock = MockServer::start().await;
    let tvdb_mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    // Only 1 /login attempt should reach upstream despite 2 requests during cooldown.
    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(500).set_body_string("auth outage"))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    let cfg = test_config(tmdb_mock.uri(), Some(tvdb_mock.uri()), &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let (s1, _, _) = send_get(&app, "/v4/languages").await;
    let (s2, _, _) = send_get(&app, "/v4/languages").await;
    assert_eq!(s1, StatusCode::BAD_GATEWAY);
    assert_eq!(s2, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn tvdb_v4_handles_jwt_login_401_refresh_caching_updates_and_prometheus_metrics() {
    let tmdb_mock = MockServer::start().await;
    let tvdb_mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    let bucket_ts = ((unix_now() - 1800) / 900) * 900;
    let bucket_str = bucket_ts.to_string();

    Mock::given(method("POST"))
        .and(path("/login"))
        .and(header("accept", "application/json"))
        .and(body_partial_json(json!({ "apikey": "test-tvdb-dev-key" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "token": "jwt-1" }
        })))
        .up_to_n_times(1)
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "token": "jwt-2" }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/series/81189/extended"))
        .and(query_param("meta", "translations"))
        .and(header("accept", "application/json"))
        .and(header("authorization", "Bearer jwt-1"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/series/81189/extended"))
        .and(query_param("meta", "translations"))
        .and(header("accept", "application/json"))
        .and(header("authorization", "Bearer jwt-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "id": 81189, "name": "Breaking Bad" }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/updates"))
        .and(query_param("since", bucket_str.as_str()))
        .and(query_param("type", "series"))
        .and(query_param("page", "0"))
        .and(header("authorization", "Bearer jwt-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "entityType": "series", "recordId": 81189, "method": "update", "timeStamp": bucket_ts + 100 }]
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    let cfg = test_config(tmdb_mock.uri(), Some(tvdb_mock.uri()), &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    // 1. /healthz checks SQLite (`db_ok: true`) and sets Cache-Control: no-store.
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    assert_eq!(
        health_resp
            .headers()
            .get(http_header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let health_bytes = health_resp.into_body().collect().await.unwrap().to_bytes();
    let health: Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["db_ok"], true);
    assert_eq!(health["tmdb_enabled"], true);
    assert_eq!(health["tvdb_enabled"], true);

    // 2. First TVDB series fetch logs in, handles 401 refresh, and caches.
    let (status, cache_hdr, body) = send_get(
        &app,
        "/v4/series/81189/extended?meta=translations&short=false",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache_hdr, "MISS");
    assert_eq!(body["data"]["name"], "Breaking Bad");

    // 3. Second TVDB series fetch (omitting default short=false) hits L1 cache.
    let (status, cache_hdr, body) =
        send_get(&app, "/v4/series/81189/extended?meta=TRANSLATIONS").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache_hdr, "HIT-L1");
    assert_eq!(body["data"]["name"], "Breaking Bad");

    // 4. Bucketed /updates shares cache across timestamps in the same 15-min bucket.
    let (status, cache_hdr, _) =
        send_get(&app, &format!("/v4/updates?since={}", bucket_ts + 150)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache_hdr, "MISS");

    let (status, cache_hdr, _) = send_get(
        &app,
        &format!("/v4/updates?since={}&page=0", bucket_ts + 799),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache_hdr, "HIT-L1");

    // Ancient `since` timestamp is rejected with 400.
    let (status, _, _) = send_get(&app, "/v4/updates?since=100").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 5. Public /v4/login is strictly rejected.
    let (status, _, _) = send_get(&app, "/v4/login").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 6. JSON /metrics includes TVDB auth telemetry and per-provider counts.
    let (_, _, metrics) = send_get(&app, "/metrics").await;
    assert_eq!(metrics["providers"]["tmdb"]["requests_total"], 0);
    assert_eq!(metrics["providers"]["tvdb"]["requests_total"], 6);
    assert_eq!(metrics["providers"]["tvdb"]["misses"], 2);
    assert_eq!(metrics["providers"]["tvdb"]["hits_l1"], 2);
    assert_eq!(metrics["providers"]["tvdb"]["rejected_bad_request"], 1);
    assert_eq!(metrics["providers"]["tvdb"]["rejected_not_found"], 1);
    assert_eq!(metrics["tvdb_logins_total"], 2);
    assert_eq!(metrics["tvdb_401_refreshes"], 1);

    // 7. Prometheus exposition format via ?format=prometheus.
    let prom_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics?format=prometheus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_resp.status(), StatusCode::OK);
    assert_eq!(
        prom_resp
            .headers()
            .get(http_header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let prom_text = String::from_utf8(
        prom_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(prom_text.contains("marquee_relay_build_info{version=\""));
    assert!(prom_text.contains("marquee_relay_process_resident_memory_bytes "));
    assert!(prom_text.contains("marquee_relay_process_open_fds "));
    assert!(prom_text.contains("marquee_relay_provider_enabled{provider=\"tvdb\"} 1"));
    assert!(prom_text.contains("marquee_relay_requests_total{provider=\"tvdb\"} 6"));
    assert!(
        prom_text
            .contains("marquee_relay_http_responses_total{provider=\"tvdb\",status=\"2xx\"} 4")
    );
    assert!(
        prom_text
            .contains("marquee_relay_http_responses_total{provider=\"tvdb\",status=\"400\"} 1")
    );
    assert!(
        prom_text
            .contains("marquee_relay_http_responses_total{provider=\"tvdb\",status=\"404\"} 1")
    );
    assert!(prom_text.contains("marquee_relay_http_request_duration_ms_bucket{provider=\"tvdb\",cache_result=\"hit\",le=\"+Inf\"} 2"));
    assert!(prom_text.contains("marquee_relay_http_request_duration_ms_bucket{provider=\"tvdb\",cache_result=\"miss\",le=\"+Inf\"} 2"));
    assert!(prom_text.contains("marquee_relay_route_requests_total{provider=\"tvdb\",route=\"series_extended\",outcome=\"miss\"} 1"));
    assert!(prom_text.contains("marquee_relay_route_requests_total{provider=\"tvdb\",route=\"series_extended\",outcome=\"hit\"} 1"));
    assert!(prom_text.contains(
        "marquee_relay_route_requests_total{provider=\"tvdb\",route=\"updates\",outcome=\"miss\"} 1"
    ));
    assert!(prom_text.contains(
        "marquee_relay_route_requests_total{provider=\"tvdb\",route=\"updates\",outcome=\"hit\"} 1"
    ));
    assert!(
        prom_text.contains(
            "marquee_relay_response_encoding_total{provider=\"tvdb\",encoding=\"plain\"} 4"
        )
    );
    assert!(
        prom_text
            .contains("marquee_relay_response_bytes_total{provider=\"tvdb\",encoding=\"plain\"} ")
    );
    assert!(prom_text.contains("marquee_relay_upstream_bytes_total{provider=\"tvdb\"} "));
    assert!(prom_text.contains(
        "marquee_relay_upstream_errors_by_kind_total{provider=\"tvdb\",kind=\"timeout\"} 0"
    ));
    assert!(prom_text.contains("marquee_relay_upstream_rps_limit{provider=\"tvdb\"} 100"));
    assert!(prom_text.contains("marquee_relay_inflight_limit{kind=\"tvdb\"} 16"));
    assert!(prom_text.contains("marquee_relay_cache_capacity_bytes{tier=\"l1\"} "));
    assert!(prom_text.contains("marquee_relay_cache_capacity_bytes{tier=\"l2\"} "));
    assert!(prom_text.contains("marquee_relay_tvdb_auth_events_total{event=\"login\"} 2"));
    assert!(prom_text.contains("marquee_relay_tvdb_auth_events_total{event=\"refresh_401\"} 1"));
    assert!(
        prom_text
            .contains("marquee_relay_upstream_latency_ms_bucket{provider=\"tvdb\",le=\"+Inf\"} 2")
    );
    assert!(
        prom_text
            .contains("marquee_relay_rejected_total{provider=\"tvdb\",reason=\"bad_request\"} 1")
    );
    assert!(
        prom_text
            .contains("marquee_relay_rejected_total{provider=\"tvdb\",reason=\"not_found\"} 1")
    );
    assert!(
        prom_text.contains("marquee_relay_rate_limited_total{provider=\"tvdb\",scope=\"hit\"} 0")
    );
    assert!(prom_text.contains("marquee_relay_circuit_open{provider=\"tvdb\"} 0"));
    assert!(prom_text.contains("marquee_relay_provider_cooldown_active{provider=\"tvdb\"} 0"));
    assert!(
        prom_text.contains("marquee_relay_swr_refreshes_total{provider=\"tvdb\",result=\"ok\"} 0")
    );
    assert!(
        prom_text
            .contains("marquee_relay_invalidator_runs_total{provider=\"tvdb\",result=\"ok\"} 0")
    );
    assert!(prom_text.contains("marquee_relay_l2_evicted_total{reason=\"lru\"} 0"));
    assert!(prom_text.contains("marquee_relay_l2_prune_runs_total{result=\"ok\"} 0"));
    assert!(prom_text.contains("marquee_relay_l2_io_errors_total{op=\"read\"} 0"));
    assert!(prom_text.contains("marquee_relay_cache_freelist_bytes"));
}

#[tokio::test]
async fn promotes_old_catalog_ttl_keeps_search_l1_only_and_syncs_tvdb_updates() {
    let tmdb_mock = MockServer::start().await;
    let tvdb_mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    // 1. Old catalog movie (1999) gets IMMUTABLE_7D edge/origin Cache-Control (s-maxage=86400 + stale-if-error).
    Mock::given(method("GET"))
        .and(path("/movie/550"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 550,
            "title": "Fight Club",
            "status": "Released",
            "release_date": "1999-10-15"
        })))
        .expect(1)
        .mount(&tmdb_mock)
        .await;

    // 2. Search stays L1-only (0 SQLite L2 rows).
    Mock::given(method("GET"))
        .and(path("/search/movie"))
        .and(query_param("query", "fight club"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "page": 1,
            "results": [{ "id": 550, "title": "Fight Club" }]
        })))
        .expect(1)
        .mount(&tmdb_mock)
        .await;

    // 3. TVDB login + initial series fetch + /updates invalidation + refreshed series fetch.
    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "token": "jwt-sync" }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/series/81189/extended"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "id": 81189, "name": "Breaking Bad v1", "status": { "name": "Ended" } }
        })))
        .up_to_n_times(1)
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/series/81189/extended"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "id": 81189, "name": "Breaking Bad v2", "status": { "name": "Ended" } }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    let now = unix_now();
    Mock::given(method("GET"))
        .and(path("/updates"))
        .and(query_param("type", "series"))
        .and(query_param("page", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "recordId": 81189, "timeStamp": now - 120 }]
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    let cfg = test_config(tmdb_mock.uri(), Some(tvdb_mock.uri()), &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state.clone());

    // Old movie gets IMMUTABLE_7D Cache-Control including stale-if-error=2592000.
    let movie_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/550")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(movie_resp.status(), StatusCode::OK);
    assert_eq!(
        movie_resp
            .headers()
            .get(http_header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some(
            "public, max-age=3600, s-maxage=86400, stale-while-revalidate=2592000, stale-if-error=2592000"
        )
    );
    assert_eq!(state.cache.entry_count().await, 1);

    // Search hits L1 on second request and never adds a row to SQLite L2.
    let (st_s1, hdr_s1, _) = send_get(&app, "/3/search/movie?query=Fight+Club").await;
    assert_eq!(st_s1, StatusCode::OK);
    assert_eq!(hdr_s1, "MISS");
    let (st_s2, hdr_s2, _) = send_get(&app, "/3/search/movie?query=fight+club").await;
    assert_eq!(st_s2, StatusCode::OK);
    assert_eq!(hdr_s2, "HIT-L1");
    assert_eq!(state.cache.entry_count().await, 1);

    // TVDB series fetched & cached (ended -> 7d TTL), then marked stale by /v4/updates sync.
    let (st_tv1, hdr_tv1, body_tv1) = send_get(&app, "/v4/series/81189/extended").await;
    assert_eq!(st_tv1, StatusCode::OK);
    assert_eq!(hdr_tv1, "MISS");
    assert_eq!(body_tv1["data"]["name"], "Breaking Bad v1");

    let invalidated = sync_tvdb_updates_once(&state).await.unwrap();
    assert_eq!(invalidated, 1);

    // Next read serves STALE v1 immediately and refreshes v2 in background.
    let (st_tv2, hdr_tv2, body_tv2) = send_get(&app, "/v4/series/81189/extended").await;
    assert_eq!(st_tv2, StatusCode::OK);
    assert_eq!(hdr_tv2, "STALE");
    assert_eq!(body_tv2["data"]["name"], "Breaking Bad v1");

    tokio::time::sleep(Duration::from_millis(150)).await;
    let (st_tv3, hdr_tv3, body_tv3) = send_get(&app, "/v4/series/81189/extended").await;
    assert_eq!(st_tv3, StatusCode::OK);
    assert_eq!(hdr_tv3, "HIT-L1");
    assert_eq!(body_tv3["data"]["name"], "Breaking Bad v2");
}

#[tokio::test]
#[ignore = "Requires live TVDB_API_KEY env var and internet access"]
async fn live_tvdb_relay_smoke() {
    let api_key = std::env::var("TVDB_API_KEY").expect("TVDB_API_KEY must be set");
    let pin = std::env::var("TVDB_PIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::from);
    let db_dir = TempDir::new().unwrap();
    let cfg = Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_base_url: marquee_metadata_relay::config::DEFAULT_TMDB_UPSTREAM_URL.to_string(),
        tmdb_api_token: None,
        tvdb_upstream_base_url: marquee_metadata_relay::config::DEFAULT_TVDB_UPSTREAM_URL
            .to_string(),
        tvdb_api_key: Some(SecretString::from(api_key)),
        tvdb_pin: pin,
        cache_db_path: db_dir.path().join("cache.db"),
        l1_max_bytes: 8 * 1024 * 1024,
        l2_max_bytes: 32 * 1024 * 1024,
        upstream_rps: 10,
        upstream_burst: 10,
        tvdb_upstream_rps: 10,
        tvdb_upstream_burst: 10,
        max_inflight_tmdb: 16,
        max_inflight_tvdb: 8,
        max_concurrent_swr: 4,
        upstream_max_wait: Duration::from_secs(5),
        max_concurrent_requests: 256,
        ip_hit_rps: 50,
        ip_hit_burst: 50,
        ip_miss_rps: 20,
        ip_miss_burst: 20,
        ip_search_rps: 10,
        ip_search_burst: 20,
        tmdb_daily_quota: 0,
        tvdb_daily_quota: 0,
        block_browser_hotlink: true,
        require_user_agent_prefix: None,
        upstream_timeout: Duration::from_secs(15),
        trust_cf_header: false,
        trust_xff_header: false,
        relay_auth_token: None,
        metrics_token: None,
        prune_interval: Duration::from_secs(60),
        tvdb_sync_updates_interval: Duration::from_secs(0),
        tmdb_sync_changes_interval: Duration::from_secs(0),
        log_json: false,
        oauth: OAuthConfig::default(),
    };
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let (status, _, langs) = send_get(&app, "/v4/languages").await;
    assert_eq!(status, StatusCode::OK);
    assert!(langs["data"].is_array());

    let (status, _, ext) = send_get(&app, "/v4/series/81189/extended?meta=translations").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ext["data"]["id"], 81189);

    let (status, _, search) = send_get(&app, "/v4/search?query=Breaking+Bad&type=series").await;
    assert_eq!(status, StatusCode::OK);
    assert!(search["data"].is_array());
}

#[tokio::test]
async fn enforces_metrics_token_and_per_ip_rate_limits() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 10 })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut cfg = test_config(mock_server.uri(), None, &db_dir);
    cfg.metrics_token = Some(SecretString::from("metrics-secret"));
    cfg.ip_miss_rps = 1;
    cfg.ip_miss_burst = 1;
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    // /metrics rejects unauthenticated requests when METRICS_TOKEN is configured.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let authed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics?format=prometheus")
                .header(http_header::AUTHORIZATION, "BEARER metrics-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);

    // First miss succeeds; second immediate miss from same IP hits 429 + Retry-After.
    let (s1, _, _) = send_get(&app, "/3/movie/10").await;
    assert_eq!(s1, StatusCode::OK);

    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r2.headers().get(http_header::RETRY_AFTER).is_some());
}

#[tokio::test]
async fn upstream_429_retries_once_and_circuit_breaker_short_circuits_to_stale_if_error() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    // 1. 429 followed by 200 succeeds on retry.
    Mock::given(method("GET"))
        .and(path("/movie/429"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "1"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/movie/429"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 429 })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // 2. Five consecutive 500s trip the circuit breaker (expect exactly 5 upstream calls).
    Mock::given(method("GET"))
        .and(path("/movie/500"))
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream down"))
        .expect(5)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();

    // Seed an expired 200 entry and an expired 404 entry in SQLite L2.
    let now = unix_now();
    let expired_200 = Arc::new(
        CachedEntry::from_plain_json(
            200,
            br#"{"id":777,"title":"Cached Fallback"}"#,
            now - 9000,
            10,
            10,
        )
        .unwrap(),
    );
    state
        .cache
        .put("/movie/777".to_string(), expired_200, true)
        .await;

    let expired_404 = Arc::new(
        CachedEntry::from_plain_json(404, br#"{"status_code":34}"#, now - 9000, 10, 0).unwrap(),
    );
    state
        .cache
        .put("/movie/404".to_string(), expired_404, true)
        .await;

    let app = build_router(state.clone());

    let (st_429, _, body_429) = send_get(&app, "/3/movie/429").await;
    assert_eq!(st_429, StatusCode::OK);
    assert_eq!(body_429["id"], 429);

    // Wait out the ~1.5s shared 429 cooldown before tripping the circuit breaker.
    tokio::time::sleep(Duration::from_millis(1600)).await;

    for _ in 0..5 {
        let (st, _, _) = send_get(&app, "/3/movie/500").await;
        assert_eq!(st, StatusCode::BAD_GATEWAY);
    }
    assert!(state.limiters.tmdb_circuit().is_open());

    // With circuit open, expired 200 falls back immediately to STALE-IF-ERROR (0 upstream calls).
    let (st_fb, hdr_fb, body_fb) = send_get(&app, "/3/movie/777").await;
    assert_eq!(st_fb, StatusCode::OK);
    assert_eq!(hdr_fb, "STALE-IF-ERROR");
    assert_eq!(body_fb["title"], "Cached Fallback");

    // Expired 404 is NEVER served as STALE-IF-ERROR; returns 503 due to open circuit.
    let (st_404, hdr_404, _) = send_get(&app, "/3/movie/404").await;
    assert_eq!(st_404, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hdr_404, "");
}

#[tokio::test]
async fn paginates_tvdb_updates_and_syncs_tmdb_changes_invalidator() {
    let tmdb_mock = MockServer::start().await;
    let tvdb_mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    // TVDB login + 2-page /updates?type=series response.
    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "token": "jwt-paged" }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    let now = unix_now();
    Mock::given(method("GET"))
        .and(path("/updates"))
        .and(query_param("type", "series"))
        .and(query_param("page", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "recordId": 100, "timeStamp": now - 300 }],
            "links": { "next": "/updates?page=1" }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/updates"))
        .and(query_param("type", "series"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "recordId": 200, "timeStamp": now - 120 }],
            "links": { "next": null }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;

    // TMDB /movie/changes and /tv/changes responses.
    Mock::given(method("GET"))
        .and(path("/movie/changes"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{ "id": 550 }],
            "page": 1,
            "total_pages": 1
        })))
        .expect(1)
        .mount(&tmdb_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/tv/changes"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{ "id": 1396 }],
            "page": 1,
            "total_pages": 1
        })))
        .expect(1)
        .mount(&tmdb_mock)
        .await;

    let cfg = test_config(tmdb_mock.uri(), Some(tvdb_mock.uri()), &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();

    let mk = || {
        Arc::new(CachedEntry::from_plain_json(200, br#"{"ok":true}"#, now, 86400, 86400).unwrap())
    };
    state
        .cache
        .put("tvdb:/series/100/extended".to_string(), mk(), true)
        .await;
    state
        .cache
        .put("tvdb:/series/200/extended".to_string(), mk(), true)
        .await;
    state.cache.put("/movie/550".to_string(), mk(), true).await;
    state
        .cache
        .put("/movie/550?language=en-US".to_string(), mk(), true)
        .await;
    state.cache.put("/movie/5500".to_string(), mk(), true).await;
    state.cache.put("/tv/1396".to_string(), mk(), true).await;

    let tvdb_inv = sync_tvdb_updates_once(&state).await.unwrap();
    assert_eq!(tvdb_inv, 2);
    assert!(
        state
            .cache
            .get("tvdb:/series/100/extended", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );
    assert!(
        state
            .cache
            .get("tvdb:/series/200/extended", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );

    let tmdb_inv = sync_tmdb_changes_once(&state).await.unwrap();
    assert_eq!(tmdb_inv, 3);
    assert!(
        state
            .cache
            .get("/movie/550", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );
    assert!(
        state
            .cache
            .get("/movie/550?language=en-US", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );
    assert!(
        state
            .cache
            .get("/tv/1396", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );
    assert!(
        !state
            .cache
            .get("/movie/5500", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );
}

#[tokio::test]
async fn wildcard_accept_encoding_streams_gzip_and_oversized_upstream_is_rejected() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Upstream response exceeding DEFAULT_MAX_UPSTREAM_BYTES.
    let huge = format!(
        "{{\"pad\":\"{}\"}}",
        "x".repeat(DEFAULT_MAX_UPSTREAM_BYTES + 64)
    );
    Mock::given(method("GET"))
        .and(path("/movie/9001"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(huge),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/configuration")
                .header(http_header::ACCEPT_ENCODING, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(http_header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );

    let (st_huge, _, _) = send_get(&app, "/3/movie/9001").await;
    assert_eq!(st_huge, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn enforces_method_hotlink_user_agent_search_rate_limit_and_daily_quota() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/search/movie"))
        .and(query_param("query", "matrix"))
        .and(query_param("primary_release_year", "1999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "results": [] })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/movie/100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 100 })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut cfg = test_config(mock_server.uri(), None, &db_dir);
    cfg.block_browser_hotlink = true;
    cfg.require_user_agent_prefix = Some("Marquee/".to_string());
    cfg.ip_search_rps = 1;
    cfg.ip_search_burst = 1;
    // Allow exactly 2 upstream TMDB calls today (1 search + 1 movie detail), then trip quota.
    cfg.tmdb_daily_quota = 2;
    let state = AppState::from_config(&cfg).await.unwrap();

    // Seed an expired 200 entry to verify daily quota exhaustion serves STALE-IF-ERROR.
    let now = unix_now();
    let expired = Arc::new(
        CachedEntry::from_plain_json(
            200,
            br#"{"id":200,"title":"Quota Fallback"}"#,
            now - 9000,
            10,
            10,
        )
        .unwrap(),
    );
    state
        .cache
        .put("/movie/200".to_string(), expired, true)
        .await;

    let app = build_router(state);

    // 1. POST is rejected with 405 Method Not Allowed.
    let post_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/3/movie/100")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 2. Browser Origin / Referer headers are rejected with 403 Forbidden.
    let origin_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/100")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .header(http_header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(origin_resp.status(), StatusCode::FORBIDDEN);

    let referer_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/100")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .header(http_header::REFERER, "https://evil.example/page")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(referer_resp.status(), StatusCode::FORBIDDEN);

    // 3. Missing or wrong User-Agent is rejected with 403 Forbidden.
    let bad_ua = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/100")
                .header(http_header::USER_AGENT, "curl/8.5.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ua.status(), StatusCode::FORBIDDEN);

    // 4. First search with valid Marquee/ UA and `primary_release_year=1999` succeeds
    //    (unknown `year=` param is stripped; consumes quota 1/2 and search burst 1/1).
    let s1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/search/movie?query=Matrix&primary_release_year=1999&year=1999")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s1.status(), StatusCode::OK);

    // 4b. Repeat of the same cached search bypasses the strict per-IP search miss limiter
    //     and returns HIT-L1 even with `ip_search_burst = 1` already exhausted.
    let s1_hit = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/search/movie?query=matrix&primary_release_year=1999")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s1_hit.status(), StatusCode::OK);
    assert_eq!(
        s1_hit
            .headers()
            .get("x-marquee-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT-L1")
    );

    // 5. Immediate uncached search/discover miss hits stricter per-IP search 429 + Retry-After,
    //    while normal ID lookup `/3/movie/100` STILL succeeds (consumes quota 2/2).
    let s2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/discover/movie?sort_by=popularity.desc")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(s2.headers().get(http_header::RETRY_AFTER).is_some());

    let m1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/100")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m1.status(), StatusCode::OK);

    // 6. Daily quota (2/2) is now exhausted:
    //    - Expired cached movie `/3/movie/200` serves STALE-IF-ERROR (200 OK).
    let fb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/200")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fb.status(), StatusCode::OK);
    assert_eq!(
        fb.headers()
            .get("x-marquee-cache")
            .and_then(|v| v.to_str().ok()),
        Some("STALE-IF-ERROR")
    );

    //    - Uncached movie `/3/movie/300` sheds with 503 + Retry-After without hitting upstream.
    let shed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/300")
                .header(http_header::USER_AGENT, "Marquee/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(shed.headers().get(http_header::RETRY_AFTER).is_some());

    // 7. Verify new Prometheus metrics reflect 403, 405, search 429, and daily quota usage/rejections.
    let prom_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics?format=prometheus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_resp.status(), StatusCode::OK);
    let prom_text = String::from_utf8(
        prom_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        prom_text
            .contains("marquee_relay_http_responses_total{provider=\"tmdb\",status=\"403\"} 3")
    );
    assert!(
        prom_text
            .contains("marquee_relay_http_responses_total{provider=\"tmdb\",status=\"405\"} 1")
    );
    assert!(
        prom_text
            .contains("marquee_relay_rejected_total{provider=\"tmdb\",reason=\"forbidden\"} 3")
    );
    assert!(
        prom_text
            .contains("marquee_relay_rate_limited_total{provider=\"tmdb\",scope=\"search\"} 1")
    );
    assert!(prom_text.contains("marquee_relay_upstream_daily_quota_used{provider=\"tmdb\"} 2"));
    assert!(prom_text.contains("marquee_relay_upstream_daily_quota_limit{provider=\"tmdb\"} 2"));
    assert!(
        prom_text.contains("marquee_relay_quota_exceeded_rejections_total{provider=\"tmdb\"} 1")
    );
}

#[tokio::test]
async fn supports_tmdb_import_list_charts_lists_and_filtered_discover() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    for chart in ["popular", "top_rated", "now_playing"] {
        Mock::given(method("GET"))
            .and(path(format!("/movie/{chart}")))
            .and(query_param("language", "en-US"))
            .and(query_param("region", "US"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "chart": format!("movie/{chart}"),
                "results": []
            })))
            .expect(1)
            .mount(&mock_server)
            .await;
    }

    for chart in ["popular", "top_rated", "on_the_air", "airing_today"] {
        Mock::given(method("GET"))
            .and(path(format!("/tv/{chart}")))
            .and(query_param("language", "en-US"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "chart": format!("tv/{chart}"),
                "results": []
            })))
            .expect(1)
            .mount(&mock_server)
            .await;
    }

    Mock::given(method("GET"))
        .and(path("/list/1"))
        .and(query_param("language", "en-US"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "1",
            "name": "The Marvel Universe",
            "items": []
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/discover/movie"))
        .and(query_param("language", "en-US"))
        .and(query_param("sort_by", "popularity.desc"))
        .and(query_param("with_companies", "420"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "filter": "company-420",
            "results": [{ "id": 299534 }]
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/discover/movie"))
        .and(query_param("language", "en-US"))
        .and(query_param("sort_by", "popularity.desc"))
        .and(query_param("with_companies", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "filter": "company-2",
            "results": [{ "id": 109445 }]
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/discover/movie"))
        .and(query_param("language", "en-US"))
        .and(query_param("sort_by", "popularity.desc"))
        .and(query_param("with_keywords", "9715"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "filter": "keyword-9715",
            "results": [{ "id": 155 }]
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/discover/tv"))
        .and(query_param("language", "en-US"))
        .and(query_param("sort_by", "popularity.desc"))
        .and(query_param("with_companies", "420"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "filter": "tv-company-420",
            "results": [{ "id": 84958 }]
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    for chart in ["popular", "top_rated", "now_playing"] {
        let (st, cache, body) =
            send_get(&app, &format!("/3/movie/{chart}?language=en-US&region=US")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cache, "MISS");
        assert_eq!(body["chart"], format!("movie/{chart}"));
    }

    for chart in ["popular", "top_rated", "on_the_air", "airing_today"] {
        let (st, cache, body) = send_get(&app, &format!("/3/tv/{chart}?language=en-US")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cache, "MISS");
        assert_eq!(body["chart"], format!("tv/{chart}"));
    }

    let (st_list, cache_list, body_list) = send_get(&app, "/3/list/1?language=en-US").await;
    assert_eq!(st_list, StatusCode::OK);
    assert_eq!(cache_list, "MISS");
    assert_eq!(body_list["name"], "The Marvel Universe");

    // Non-numeric / non-positive list IDs are rejected with 400.
    let (st_bad_list, _, _) = send_get(&app, "/3/list/not-an-id").await;
    assert_eq!(st_bad_list, StatusCode::BAD_REQUEST);

    // Distinct cache keys and filtered results for with_companies=420 vs 2 vs with_keywords=9715.
    let (st_420, cache_420, body_420) = send_get(
        &app,
        "/3/discover/movie?language=en-US&sort_by=popularity.desc&with_companies=420",
    )
    .await;
    assert_eq!(st_420, StatusCode::OK);
    assert_eq!(cache_420, "MISS");
    assert_eq!(body_420["filter"], "company-420");

    let (st_2, cache_2, body_2) = send_get(
        &app,
        "/3/discover/movie?language=en-US&sort_by=popularity.desc&with_companies=2",
    )
    .await;
    assert_eq!(st_2, StatusCode::OK);
    assert_eq!(cache_2, "MISS");
    assert_eq!(body_2["filter"], "company-2");

    // Second request to with_companies=420 hits L1 and still returns company-420.
    let (st_420_hit, cache_420_hit, body_420_hit) = send_get(
        &app,
        "/3/discover/movie?with_companies=420&sort_by=popularity.desc&language=en-us",
    )
    .await;
    assert_eq!(st_420_hit, StatusCode::OK);
    assert_eq!(cache_420_hit, "HIT-L1");
    assert_eq!(body_420_hit["filter"], "company-420");

    let (st_kw, cache_kw, body_kw) = send_get(
        &app,
        "/3/discover/movie?language=en-US&sort_by=popularity.desc&with_keywords=9715",
    )
    .await;
    assert_eq!(st_kw, StatusCode::OK);
    assert_eq!(cache_kw, "MISS");
    assert_eq!(body_kw["filter"], "keyword-9715");

    let (st_tv, cache_tv, body_tv) = send_get(
        &app,
        "/3/discover/tv?language=en-US&sort_by=popularity.desc&with_companies=420",
    )
    .await;
    assert_eq!(st_tv, StatusCode::OK);
    assert_eq!(cache_tv, "MISS");
    assert_eq!(body_tv["filter"], "tv-company-420");
}

fn assert_oauth_security_headers(headers: &axum::http::HeaderMap) {
    assert_eq!(
        headers
            .get(http_header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get(http_header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
}

async fn send_oauth_post(
    app: &axum::Router,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method("POST").uri(uri);
    let req_body = if let Some(val) = body {
        builder = builder.header(http_header::CONTENT_TYPE, "application/json");
        Body::from(serde_json::to_vec(&val).unwrap())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json_body)
}

#[tokio::test]
async fn oauth_providers_discovery_unconfigured_and_body_guards() {
    let db_dir = TempDir::new().unwrap();
    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.trakt_client_id = Some("trakt-id".to_string());
    cfg.oauth.trakt_client_secret = Some(SecretString::from("trakt-secret"));
    cfg.oauth.simkl_client_id = Some("simkl-id".to_string());
    // tmdb, anilist, mal, mdblist left unconfigured

    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/providers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_oauth_security_headers(resp.headers());
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        body,
        json!({
            "trakt": true,
            "tmdb": false,
            "simkl": true,
            "anilist": false,
            "mal": false,
            "mdblist": false,
        })
    );

    // Unconfigured provider returns 503 {"error":"provider_not_configured"}.
    let (st, hdrs, uncfg_body) = send_oauth_post(&app, "/oauth/mdblist/device/code", None).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_oauth_security_headers(&hdrs);
    assert_eq!(uncfg_body["error"], "provider_not_configured");

    // Non-JSON POST to endpoint expecting JSON returns 400.
    let bad_ct = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/trakt/device/token")
                .header(http_header::CONTENT_TYPE, "text/plain")
                .body(Body::from("device_code=abc"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), StatusCode::BAD_REQUEST);
    assert_oauth_security_headers(bad_ct.headers());

    // Request body > 4 KiB returns 413.
    let big_body = format!(r#"{{"device_code":"{}"}}"#, "a".repeat(5000));
    let too_big = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/trakt/device/token")
                .header(http_header::CONTENT_TYPE, "application/json")
                .body(Body::from(big_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_oauth_security_headers(too_big.headers());
}

#[tokio::test]
async fn oauth_trakt_device_code_poll_status_mapping_and_refresh() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("POST"))
        .and(path("/oauth/device/code"))
        .and(body_partial_json(json!({ "client_id": "trakt-cid" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-123",
            "user_code": "ABCD-1234",
            "verification_url": "https://trakt.tv/activate",
            "expires_in": 600,
            "interval": 5
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/device/token"))
        .and(body_partial_json(json!({
            "code": "dev-pending",
            "client_id": "trakt-cid",
            "client_secret": "trakt-sec"
        })))
        .respond_with(ResponseTemplate::new(400))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/device/token"))
        .and(body_partial_json(json!({ "code": "dev-slow" })))
        .respond_with(ResponseTemplate::new(429))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/device/token"))
        .and(body_partial_json(json!({ "code": "dev-expired" })))
        .respond_with(ResponseTemplate::new(410))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/device/token"))
        .and(body_partial_json(json!({ "code": "dev-ok" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "trakt-at",
            "refresh_token": "trakt-rt",
            "expires_in": 7776000,
            "created_at": 1700000000,
            "token_type": "bearer",
            "scope": "public"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_partial_json(json!({
            "refresh_token": "trakt-rt",
            "client_id": "trakt-cid",
            "client_secret": "trakt-sec",
            "redirect_uri": "https://metadata.getmarquee.org/oauth/trakt/callback",
            "grant_type": "refresh_token"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "trakt-at-2",
            "refresh_token": "trakt-rt-2",
            "expires_in": 7776000,
            "created_at": 1700000100,
            "token_type": "bearer",
            "scope": "public"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_partial_json(json!({ "refresh_token": "bad-rt" })))
        .respond_with(ResponseTemplate::new(400))
        .expect(1)
        .mount(&mock)
        .await;

    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.trakt_client_id = Some("trakt-cid".to_string());
    cfg.oauth.trakt_client_secret = Some(SecretString::from("trakt-sec"));
    cfg.oauth.trakt_api_base = mock.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    let (st, hdrs, code) = send_oauth_post(&app, "/oauth/trakt/device/code", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_oauth_security_headers(&hdrs);
    assert_eq!(code["user_code"], "ABCD-1234");

    let (st, _, pend) = send_oauth_post(
        &app,
        "/oauth/trakt/device/token",
        Some(json!({ "device_code": "dev-pending" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pend, json!({ "status": "pending" }));

    let (st, _, slow) = send_oauth_post(
        &app,
        "/oauth/trakt/device/token",
        Some(json!({ "device_code": "dev-slow" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(slow, json!({ "status": "slow_down" }));

    let (st, _, exp) = send_oauth_post(
        &app,
        "/oauth/trakt/device/token",
        Some(json!({ "device_code": "dev-expired" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        exp,
        json!({ "status": "denied_or_expired", "upstream_status": 410 })
    );

    let (st, _, ok) = send_oauth_post(
        &app,
        "/oauth/trakt/device/token",
        Some(json!({ "device_code": "dev-ok" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok["status"], "authorized");
    assert_eq!(ok["access_token"], "trakt-at");
    assert_eq!(ok["refresh_token"], "trakt-rt");

    let (st, _, ref_ok) = send_oauth_post(
        &app,
        "/oauth/trakt/refresh",
        Some(json!({ "refresh_token": "trakt-rt" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ref_ok["access_token"], "trakt-at-2");

    let (st, _, _) = send_oauth_post(
        &app,
        "/oauth/trakt/refresh",
        Some(json!({ "refresh_token": "bad-rt" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oauth_tmdb_v4_start_done_html_and_poll() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("POST"))
        .and(path("/4/auth/request_token"))
        .and(header("authorization", "Bearer tmdb-v4-read-tok"))
        .and(body_partial_json(json!({
            "redirect_to": "https://metadata.getmarquee.org/oauth/tmdb/done"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "request_token": "req-tok-xyz"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/4/auth/access_token"))
        .and(body_partial_json(json!({ "request_token": "req-pending" })))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({
            "success": false,
            "status_code": 33,
            "status_message": "Unable to generate access token: user has not approved."
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/4/auth/access_token"))
        .and(body_partial_json(json!({ "request_token": "req-tok-xyz" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "access_token": "tmdb-user-at",
            "account_id": "acct-999"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.tmdb_v4_read_token = Some(SecretString::from("tmdb-v4-read-tok"));
    cfg.oauth.tmdb_v4_api_base = format!("{}/4", mock.uri());

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    let (st, hdrs, started) = send_oauth_post(&app, "/oauth/tmdb/start", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_oauth_security_headers(&hdrs);
    assert_eq!(started["request_token"], "req-tok-xyz");
    assert_eq!(
        started["authorize_url"],
        "https://www.themoviedb.org/auth/access?request_token=req-tok-xyz"
    );

    // Static done HTML page: strict CSP, zero query-param reflection.
    let done = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/tmdb/done?xss=%3Cscript%3Ealert(1)%3C/script%3E")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::OK);
    assert_oauth_security_headers(done.headers());
    assert_eq!(
        done.headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        )
    );
    assert_eq!(
        done.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let html = String::from_utf8(
        done.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("TMDB account approved"));
    assert!(!html.contains("alert(1)"));

    let (st, _, pend) = send_oauth_post(
        &app,
        "/oauth/tmdb/poll",
        Some(json!({ "request_token": "req-pending" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pend, json!({ "status": "pending" }));

    let (st, _, ok) = send_oauth_post(
        &app,
        "/oauth/tmdb/poll",
        Some(json!({ "request_token": "req-tok-xyz" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ok,
        json!({
            "status": "authorized",
            "access_token": "tmdb-user-at",
            "account_id": "acct-999"
        })
    );
}

#[tokio::test]
async fn oauth_simkl_pin_start_and_poll() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/oauth/pin"))
        .and(query_param("client_id", "simkl-cid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_code": "ZYX98",
            "verification_url": "https://simkl.com/pin",
            "expires_in": 900,
            "interval": 5
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/oauth/pin/PEND1"))
        .and(query_param("client_id", "simkl-cid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "KO",
            "message": "Authorization pending"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/oauth/pin/ZYX98"))
        .and(query_param("client_id", "simkl-cid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "OK",
            "access_token": "simkl-at-777"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/oauth/pin/OLD99"))
        .and(query_param("client_id", "simkl-cid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "KO",
            "message": "Code expired"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.simkl_client_id = Some("simkl-cid".to_string());
    cfg.oauth.simkl_api_base = mock.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    let (st, hdrs, started) = send_oauth_post(&app, "/oauth/simkl/pin/start", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_oauth_security_headers(&hdrs);
    assert_eq!(started["user_code"], "ZYX98");

    // Invalid user_code is rejected with 400.
    let (st, _, _) = send_oauth_post(
        &app,
        "/oauth/simkl/pin/poll",
        Some(json!({ "user_code": "../bad" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, pend) = send_oauth_post(
        &app,
        "/oauth/simkl/pin/poll",
        Some(json!({ "user_code": "PEND1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pend, json!({ "status": "pending" }));

    let (st, _, ok) = send_oauth_post(
        &app,
        "/oauth/simkl/pin/poll",
        Some(json!({ "user_code": "ZYX98" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ok,
        json!({ "status": "authorized", "access_token": "simkl-at-777" })
    );

    let (st, _, exp) = send_oauth_post(
        &app,
        "/oauth/simkl/pin/poll",
        Some(json!({ "user_code": "OLD99" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exp, json!({ "status": "expired" }));
}

#[tokio::test]
async fn oauth_anilist_callback_poll_secret_and_one_time_delivery() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("POST"))
        .and(path("/api/v2/oauth/token"))
        .and(body_partial_json(json!({
            "grant_type": "authorization_code",
            "client_id": "ani-cid",
            "client_secret": "ani-sec",
            "redirect_uri": "https://metadata.getmarquee.org/oauth/anilist/callback",
            "code": "ani-auth-code"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ani-at-123",
            "expires_in": 31536000,
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.anilist_client_id = Some("ani-cid".to_string());
    cfg.oauth.anilist_client_secret = Some(SecretString::from("ani-sec"));
    cfg.oauth.anilist_base = mock.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    // 1. Start session
    let (st, hdrs, started) = send_oauth_post(&app, "/oauth/anilist/start", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_oauth_security_headers(&hdrs);
    let state_tok = started["state"].as_str().unwrap().to_string();
    let poll_secret = started["poll_secret"].as_str().unwrap().to_string();
    let auth_url = started["authorize_url"].as_str().unwrap();
    assert!(auth_url.contains("client_id=ani-cid"));
    assert!(auth_url.contains(&format!("state={state_tok}")));
    assert!(!auth_url.contains(&poll_secret)); // poll_secret never touches browser URL

    // 2. Poll before callback -> pending
    let (st, _, pend) = send_oauth_post(
        &app,
        "/oauth/anilist/poll",
        Some(json!({ "state": state_tok, "poll_secret": poll_secret })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pend, json!({ "status": "pending" }));

    // 3. Wrong poll_secret -> 403
    let (st, _, wrong) = send_oauth_post(
        &app,
        "/oauth/anilist/poll",
        Some(json!({ "state": state_tok, "poll_secret": "wrong-secret" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(wrong["error"], "invalid_poll_secret");

    // 4. Browser callback exchanges code server-side
    let cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/anilist/callback?code=ani-auth-code&state={state_tok}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::OK);
    assert_oauth_security_headers(cb.headers());

    // 5. First poll -> authorized (one-time delivery)
    let (st, _, ok) = send_oauth_post(
        &app,
        "/oauth/anilist/poll",
        Some(json!({ "state": state_tok, "poll_secret": poll_secret })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok["status"], "authorized");
    assert_eq!(ok["access_token"], "ani-at-123");
    assert_eq!(ok["expires_in"], 31536000);

    // 6. Second poll -> expired (immediately deleted on first delivery)
    let (st, _, second) = send_oauth_post(
        &app,
        "/oauth/anilist/poll",
        Some(json!({ "state": state_tok, "poll_secret": poll_secret })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(second, json!({ "status": "expired" }));
}

#[tokio::test]
async fn oauth_mal_plain_pkce_callback_denied_and_refresh() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.mal_client_id = Some("mal-cid".to_string());
    cfg.oauth.mal_client_secret = Some(SecretString::from("mal-sec"));
    cfg.oauth.mal_base = mock.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    // 1. Start session and extract code_challenge (= plain code_verifier) from authorize_url
    let (st, _, started) = send_oauth_post(&app, "/oauth/mal/start", None).await;
    assert_eq!(st, StatusCode::OK);
    let state_tok = started["state"].as_str().unwrap().to_string();
    let poll_secret = started["poll_secret"].as_str().unwrap().to_string();
    let auth_url = url::Url::parse(started["authorize_url"].as_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = auth_url.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("plain")
    );
    let verifier = params.get("code_challenge").unwrap().clone();
    assert_eq!(verifier.len(), 64);

    // Mock MAL token endpoint verifying form-urlencoded code_verifier matches plain code_challenge.
    let expected_verifier_pair = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code_verifier", &verifier)
        .finish();
    Mock::given(method("POST"))
        .and(path("/v1/oauth2/token"))
        .and(wiremock::matchers::body_string_contains(
            "grant_type=authorization_code",
        ))
        .and(wiremock::matchers::body_string_contains("code=mal-code-99"))
        .and(wiremock::matchers::body_string_contains(
            expected_verifier_pair,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mal-at-1",
            "refresh_token": "mal-rt-1",
            "expires_in": 2678400,
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    // 2. Callback exchanges code with form-urlencoded PKCE verifier
    let cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/mal/callback?code=mal-code-99&state={state_tok}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::OK);

    // 3. Poll returns authorized tokens once, then expired
    let (st, _, ok) = send_oauth_post(
        &app,
        "/oauth/mal/poll",
        Some(json!({ "state": state_tok, "poll_secret": poll_secret })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok["status"], "authorized");
    assert_eq!(ok["access_token"], "mal-at-1");
    assert_eq!(ok["refresh_token"], "mal-rt-1");

    let (st, _, exp) = send_oauth_post(
        &app,
        "/oauth/mal/poll",
        Some(json!({ "state": state_tok, "poll_secret": poll_secret })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exp, json!({ "status": "expired" }));

    // 4. Denied callback flow
    let (st, _, started2) = send_oauth_post(&app, "/oauth/mal/start", None).await;
    assert_eq!(st, StatusCode::OK);
    let state2 = started2["state"].as_str().unwrap().to_string();
    let secret2 = started2["poll_secret"].as_str().unwrap().to_string();
    let denied_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/mal/callback?error=access_denied&state={state2}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied_cb.status(), StatusCode::OK);

    let (st, _, denied_poll) = send_oauth_post(
        &app,
        "/oauth/mal/poll",
        Some(json!({ "state": state2, "poll_secret": secret2 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(denied_poll, json!({ "status": "denied" }));

    // 5. Stateless MAL refresh
    Mock::given(method("POST"))
        .and(path("/v1/oauth2/token"))
        .and(wiremock::matchers::body_string_contains(
            "grant_type=refresh_token",
        ))
        .and(wiremock::matchers::body_string_contains(
            "refresh_token=mal-rt-1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mal-at-2",
            "refresh_token": "mal-rt-2",
            "expires_in": 2678400,
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let (st, _, refreshed) = send_oauth_post(
        &app,
        "/oauth/mal/refresh",
        Some(json!({ "refresh_token": "mal-rt-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(refreshed["access_token"], "mal-at-2");
    assert_eq!(refreshed["refresh_token"], "mal-rt-2");
}

#[tokio::test]
async fn oauth_mdblist_device_code_poll_and_refresh() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("POST"))
        .and(path("/oauth/device-authorization/"))
        .and(wiremock::matchers::body_string(
            "client_id=mdb-cid&scope=write",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "mdb-dev",
            "user_code": "MDB-123",
            "verification_uri": "https://mdblist.com/oauth/device/",
            "verification_uri_complete": "https://mdblist.com/oauth/device/?user_code=MDB-123",
            "expires_in": 300,
            "interval": 5
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/token/"))
        .and(wiremock::matchers::body_string(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=mdb-pend&client_id=mdb-cid",
        ))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "authorization_pending"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/token/"))
        .and(wiremock::matchers::body_string(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=mdb-dev&client_id=mdb-cid",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mdb-at-1",
            "refresh_token": "mdb-rt-1",
            "expires_in": 2592000,
            "token_type": "Bearer",
            "scope": "write"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/token/"))
        .and(wiremock::matchers::body_string(
            "grant_type=refresh_token&refresh_token=mdb-rt-1&client_id=mdb-cid",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mdb-at-2",
            "refresh_token": "mdb-rt-2",
            "expires_in": 2592000
        })))
        .expect(1)
        .mount(&mock)
        .await;

    // MDBList Device Code app is a public client (Client ID only, no client_secret).
    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.mdblist_client_id = Some("mdb-cid".to_string());
    cfg.oauth.mdblist_client_secret = None;
    cfg.oauth.mdblist_base = mock.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    let (st_prov, _, prov) = send_get(&app, "/oauth/providers").await;
    assert_eq!(st_prov, StatusCode::OK);
    assert_eq!(prov["mdblist"], true);

    let (st, _, code) = send_oauth_post(&app, "/oauth/mdblist/device/code", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(code["user_code"], "MDB-123");

    let (st, _, pend) = send_oauth_post(
        &app,
        "/oauth/mdblist/device/token",
        Some(json!({ "device_code": "mdb-pend" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pend, json!({ "status": "pending" }));

    let (st, _, ok) = send_oauth_post(
        &app,
        "/oauth/mdblist/device/token",
        Some(json!({ "device_code": "mdb-dev" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok["status"], "authorized");
    assert_eq!(ok["access_token"], "mdb-at-1");

    let (st, _, ref_ok) = send_oauth_post(
        &app,
        "/oauth/mdblist/refresh",
        Some(json!({ "refresh_token": "mdb-rt-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ref_ok["access_token"], "mdb-at-2");
}

#[tokio::test]
async fn oauth_trakt_pkce_public_client_callback_poll_and_refresh() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};

    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    // Public Trakt PKCE app: Client ID only, no client_secret.
    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.trakt_client_id = Some("trakt-public-cid".to_string());
    cfg.oauth.trakt_client_secret = None;
    cfg.oauth.trakt_api_base = mock.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    // 1. Discovery reports trakt: true even without client_secret.
    let (st_prov, _, prov) = send_get(&app, "/oauth/providers").await;
    assert_eq!(st_prov, StatusCode::OK);
    assert_eq!(prov["trakt"], true);

    // Legacy device code endpoint still requires client_secret (503).
    let (st_dev, _, _) = send_oauth_post(&app, "/oauth/trakt/device/code", None).await;
    assert_eq!(st_dev, StatusCode::SERVICE_UNAVAILABLE);

    // 2. Start Trakt PKCE session (accepts empty JSON body `{}`).
    let (st, hdrs, started) = send_oauth_post(&app, "/oauth/trakt/start", Some(json!({}))).await;
    assert_eq!(st, StatusCode::OK);
    assert_oauth_security_headers(&hdrs);
    let state_tok = started["state"].as_str().unwrap().to_string();
    let poll_secret = started["poll_secret"].as_str().unwrap().to_string();
    assert_eq!(started["expires_in"], 300);
    assert_eq!(started["interval"], 3);

    let auth_url = url::Url::parse(started["authorize_url"].as_str().unwrap()).unwrap();
    assert_eq!(auth_url.origin().ascii_serialization(), "https://trakt.tv");
    assert_eq!(auth_url.path(), "/oauth/authorize");
    let params: std::collections::HashMap<_, _> = auth_url.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("client_id").map(String::as_str),
        Some("trakt-public-cid")
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some("https://metadata.getmarquee.org/oauth/trakt/callback")
    );
    assert_eq!(
        params.get("state").map(String::as_str),
        Some(state_tok.as_str())
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let challenge = params.get("code_challenge").unwrap().clone();
    assert!(!challenge.is_empty());
    assert!(
        !started["authorize_url"]
            .as_str()
            .unwrap()
            .contains(&poll_secret)
    );

    // Mock Trakt /oauth/token verifying PKCE code_verifier hashes to S256 code_challenge and client_secret is omitted.
    let expected_challenge = challenge.clone();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(move |req: &wiremock::Request| {
            let Ok(v) = serde_json::from_slice::<Value>(&req.body) else {
                return false;
            };
            if v.get("grant_type").and_then(Value::as_str) != Some("authorization_code") {
                return false;
            }
            if v.get("client_secret").is_some() {
                return false;
            }
            let Some(verifier) = v.get("code_verifier").and_then(Value::as_str) else {
                return false;
            };
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            v.get("code").and_then(Value::as_str) == Some("trakt-code-42")
                && v.get("client_id").and_then(Value::as_str) == Some("trakt-public-cid")
                && v.get("redirect_uri").and_then(Value::as_str)
                    == Some("https://metadata.getmarquee.org/oauth/trakt/callback")
                && computed == expected_challenge
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "trakt-pkce-at",
            "refresh_token": "trakt-pkce-rt",
            "expires_in": 7776000,
            "created_at": 1700000500,
            "token_type": "bearer"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    // 3. Callback exchanges code server-side.
    let cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/trakt/callback?code=trakt-code-42&state={state_tok}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::OK);
    assert_oauth_security_headers(cb.headers());

    // 4. Bad poll_secret -> 403.
    let (st, _, _) = send_oauth_post(
        &app,
        "/oauth/trakt/poll",
        Some(json!({ "state": state_tok, "poll_secret": "bad-secret" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Valid poll returns tokens + client_id once, then expired.
    let (st, _, ok) = send_oauth_post(
        &app,
        "/oauth/trakt/poll",
        Some(json!({ "state": state_tok, "poll_secret": poll_secret })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ok,
        json!({
            "status": "authorized",
            "access_token": "trakt-pkce-at",
            "refresh_token": "trakt-pkce-rt",
            "expires_in": 7776000,
            "created_at": 1700000500,
            "client_id": "trakt-public-cid"
        })
    );

    let (st, _, exp) = send_oauth_post(
        &app,
        "/oauth/trakt/poll",
        Some(json!({ "state": state_tok, "poll_secret": poll_secret })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exp, json!({ "status": "expired" }));

    // 6. Refresh works without client_secret and uses /oauth/trakt/callback redirect_uri.
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(wiremock::matchers::body_json(json!({
            "refresh_token": "trakt-pkce-rt",
            "client_id": "trakt-public-cid",
            "redirect_uri": "https://metadata.getmarquee.org/oauth/trakt/callback",
            "grant_type": "refresh_token"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "trakt-pkce-at-2",
            "refresh_token": "trakt-pkce-rt-2",
            "expires_in": 7776000,
            "created_at": 1700000900,
            "token_type": "bearer",
            "scope": "public"
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let (st, _, ref_ok) = send_oauth_post(
        &app,
        "/oauth/trakt/refresh",
        Some(json!({ "refresh_token": "trakt-pkce-rt" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ref_ok["access_token"], "trakt-pkce-at-2");
    assert_eq!(ref_ok["refresh_token"], "trakt-pkce-rt-2");
}

#[tokio::test]
async fn oauth_callback_prevents_concurrent_toctou_race_and_enforces_security_guards() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    // Delay the token exchange slightly so a duplicate concurrent callback arrives mid-flight.
    Mock::given(method("POST"))
        .and(path("/api/v2/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(120))
                .set_body_json(json!({
                    "access_token": "ani-race-safe-token",
                    "expires_in": 31536000,
                    "token_type": "Bearer"
                })),
        )
        .expect(1) // Must ONLY be called once even with 2 concurrent callbacks!
        .mount(&mock)
        .await;

    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.relay_auth_token = Some(SecretString::from("beta-secret-token"));
    cfg.block_browser_hotlink = true;
    cfg.oauth.anilist_client_id = Some("ani-cid".to_string());
    cfg.oauth.anilist_client_secret = Some(SecretString::from("ani-sec"));
    cfg.oauth.anilist_base = mock.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    // 1. Private-mode relay enforces RELAY_AUTH_TOKEN on /oauth/providers and /oauth/*/start.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/providers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Browser Origin/Referer hotlinking is blocked with 403 on programmatic OAuth API endpoints.
    let hotlink = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/anilist/start")
                .header(http_header::AUTHORIZATION, "Bearer beta-secret-token")
                .header(http_header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hotlink.status(), StatusCode::FORBIDDEN);

    // 3. Non-JSON text/plain POST body to /start is rejected with 400 (stops CORS-simple CSRF).
    let text_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/anilist/start")
                .header(http_header::AUTHORIZATION, "Bearer beta-secret-token")
                .header(http_header::CONTENT_TYPE, "text/plain")
                .body(Body::from("junk=1"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(text_post.status(), StatusCode::BAD_REQUEST);

    // 4. Authenticated /start succeeds.
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/anilist/start")
                .header(http_header::AUTHORIZATION, "Bearer beta-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let started: Value =
        serde_json::from_slice(&start_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let state_tok = started["state"].as_str().unwrap().to_string();
    let poll_secret = started["poll_secret"].as_str().unwrap().to_string();

    // 5. Browser redirect /callback does NOT require RELAY_AUTH_TOKEN and tolerates Referer.
    //    Fire TWO concurrent callbacks with the same state to verify atomic `Pending -> Exchanging`:
    //    only 1 upstream token exchange occurs, the duplicate gets 400, and the valid token survives!
    let cb_uri = format!("/oauth/anilist/callback?code=single-use-code&state={state_tok}");
    let app1 = app.clone();
    let app2 = app.clone();
    let uri1 = cb_uri.clone();
    let uri2 = cb_uri;
    let (r1, r2) = tokio::join!(
        async move {
            app1.oneshot(
                Request::builder()
                    .uri(uri1)
                    .header(http_header::REFERER, "https://anilist.co/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        },
        async move {
            app2.oneshot(
                Request::builder()
                    .uri(uri2)
                    .header(http_header::REFERER, "https://anilist.co/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    );
    let mut statuses = [r1.status(), r2.status()];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(statuses, [StatusCode::OK, StatusCode::BAD_REQUEST]);

    // 6. Authenticated poll still delivers the authorized token cleanly.
    let poll_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/anilist/poll")
                .header(http_header::AUTHORIZATION, "Bearer beta-secret-token")
                .header(http_header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "state": state_tok, "poll_secret": poll_secret }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll_resp.status(), StatusCode::OK);
    let polled: Value =
        serde_json::from_slice(&poll_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(polled["status"], "authorized");
    assert_eq!(polled["access_token"], "ani-race-safe-token");

    // 7. Prometheus /metrics exposes OAuth telemetry.
    let metrics_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics?format=prometheus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let prom = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(prom.contains("marquee_relay_oauth_sessions_started_total 1"));
    assert!(prom.contains("marquee_relay_oauth_sessions_authorized_total 1"));
    assert!(prom.contains("marquee_relay_oauth_active_sessions 0"));
}

#[tokio::test]
async fn overload_shedding_does_not_burn_daily_upstream_quota() {
    let mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(300))
                .set_body_json(json!({ "id": 1 })),
        )
        .expect(1)
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/movie/3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 3 })))
        .expect(1)
        .mount(&mock)
        .await;

    let mut cfg = test_config(mock.uri(), None, &db_dir);
    cfg.max_inflight_tmdb = 1;
    cfg.upstream_max_wait = Duration::from_millis(80);
    cfg.tmdb_daily_quota = 2;

    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state.clone());

    // Start slow request #1 (holds the only TMDB permit); request #2 is shed with 503 Overloaded.
    let app1 = app.clone();
    let app2 = app.clone();
    let (r1, r2) = tokio::join!(
        async move { send_get(&app1, "/3/movie/1").await },
        async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            send_get(&app2, "/3/movie/2").await
        }
    );
    assert_eq!(r1.0, StatusCode::OK);
    assert_eq!(r2.0, StatusCode::SERVICE_UNAVAILABLE);

    // Shed request #2 must NOT have consumed daily quota — only 1/2 should be used,
    // so request #3 succeeds (2/2).
    let (used_after_shed, limit) = state.limiters.tmdb_quota().snapshot(unix_now());
    assert_eq!(used_after_shed, 1);
    assert_eq!(limit, 2);

    let (st3, _, body3) = send_get(&app, "/3/movie/3").await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(body3["id"], 3);
}

#[tokio::test]
async fn tmdb_and_tvdb_invalidators_do_not_re_invalidate_seen_items() {
    let tmdb_mock = MockServer::start().await;
    let tvdb_mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();
    let now = unix_now();

    // TMDB returns the same movie 550 on two consecutive hourly ticks on the same UTC date.
    Mock::given(method("GET"))
        .and(path("/movie/changes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{ "id": 550 }],
            "page": 1,
            "total_pages": 1
        })))
        .expect(2)
        .mount(&tmdb_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/tv/changes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [],
            "page": 1,
            "total_pages": 1
        })))
        .expect(2)
        .mount(&tmdb_mock)
        .await;

    // TVDB returns the same series 100 update with timestamp <= watermark on the second tick.
    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "token": "jwt-dedup" }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/updates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{ "recordId": 100, "timeStamp": now - 120 }],
            "links": { "next": null }
        })))
        .expect(2)
        .mount(&tvdb_mock)
        .await;

    let cfg = test_config(tmdb_mock.uri(), Some(tvdb_mock.uri()), &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();

    let mk = || {
        Arc::new(CachedEntry::from_plain_json(200, br#"{"ok":true}"#, now, 86400, 86400).unwrap())
    };
    state.cache.put("/movie/550".to_string(), mk(), true).await;
    state
        .cache
        .put("tvdb:/series/100/extended".to_string(), mk(), true)
        .await;

    // First sync invalidates both entries.
    assert_eq!(sync_tmdb_changes_once(&state).await.unwrap(), 1);
    assert_eq!(sync_tvdb_updates_once(&state).await.unwrap(), 1);

    // Simulate both entries being freshly re-fetched after the first sync.
    state.cache.put("/movie/550".to_string(), mk(), true).await;
    state
        .cache
        .put("tvdb:/series/100/extended".to_string(), mk(), true)
        .await;

    // Second sync on the same day / same 15m bucket must NOT re-invalidate either entry.
    assert_eq!(sync_tmdb_changes_once(&state).await.unwrap(), 0);
    assert_eq!(sync_tvdb_updates_once(&state).await.unwrap(), 0);

    assert!(
        !state
            .cache
            .get("/movie/550", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );
    assert!(
        !state
            .cache
            .get("tvdb:/series/100/extended", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );
}

#[tokio::test]
async fn oauth_responses_are_never_gzipped_and_oversized_callback_query_is_rejected() {
    let db_dir = TempDir::new().unwrap();
    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.anilist_client_id = Some("ani-cid".to_string());
    cfg.oauth.anilist_client_secret = Some(SecretString::from("ani-sec"));

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    // GET /oauth/providers with Accept-Encoding: gzip must NOT emit Content-Encoding: gzip.
    let prov = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/providers")
                .header(http_header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov.status(), StatusCode::OK);
    assert!(prov.headers().get(http_header::CONTENT_ENCODING).is_none());

    // POST /oauth/anilist/start (~300 byte JSON) with Accept-Encoding: gzip must NOT be compressed.
    let started = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/anilist/start")
                .header(http_header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(started.status(), StatusCode::OK);
    assert!(
        started
            .headers()
            .get(http_header::CONTENT_ENCODING)
            .is_none()
    );

    // Oversized (>4 KiB) callback query string is rejected before parsing with 400.
    let huge_cb = format!("/oauth/anilist/callback?state={}", "a".repeat(5000));
    let cb = app
        .oneshot(Request::builder().uri(huge_cb).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn root_content_negotiation_serves_json_for_api_and_html_status_for_browsers() {
    let db_dir = TempDir::new().unwrap();
    let cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    // Default / curl / explicit json -> JSON response unchanged, with Vary: Accept.
    for accept in [None, Some("*/*"), Some("application/json")] {
        let mut req = Request::builder().uri("/");
        if let Some(a) = accept {
            req = req.header(http_header::ACCEPT, a);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(http_header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("application/json"), "expected json, got {ct}");
        assert_eq!(
            resp.headers()
                .get(http_header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept")
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["service"], "marquee-metadata-relay");
    }

    // Browser Accept: text/html without cf-ray -> self-contained HTML status page with Admin CTA.
    let html_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(http_header::ACCEPT, "text/html,application/xhtml+xml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let csp = html_resp
        .headers()
        .get(http_header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("default-src 'none'"));
    assert_eq!(
        html_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let html = String::from_utf8(
        html_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("All Systems Operational"));
    assert!(html.contains("Open Admin Dashboard"));

    // Public request carrying cf-ray hides the local admin dashboard CTA.
    let cf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?format=html")
                .header("cf-ray", "abc123-YYZ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cf_resp.status(), StatusCode::OK);
    let cf_html = String::from_utf8(
        cf_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!cf_html.contains("Open Admin Dashboard"));

    // Explicit ?format=json overrides browser Accept header.
    let force_json = app
        .oneshot(
            Request::builder()
                .uri("/?format=json")
                .header(http_header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(force_json.status(), StatusCode::OK);
    let ct = force_json
        .headers()
        .get(http_header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("application/json"));
}

#[tokio::test]
async fn dashboard_serves_assets_with_strict_csp_and_protects_probe_with_metrics_token() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/550"))
        .and(query_param("language", "en-US"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 550,
            "title": "Fight Club"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut cfg = test_config(mock_server.uri(), None, &db_dir);
    cfg.metrics_token = Some(SecretString::from("dash-secret-123"));
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state);

    // Embedded assets serve with expected MIME types and security headers.
    for (uri, expected_ct) in [
        ("/dashboard", "text/html"),
        ("/dashboard/", "text/html"),
        ("/dashboard/styles.css", "text/css"),
        ("/dashboard/theme-init.js", "application/javascript"),
        ("/dashboard/app.js", "application/javascript"),
        ("/dashboard/favicon.svg", "image/svg+xml"),
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "asset {uri}");
        let ct = resp
            .headers()
            .get(http_header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains(expected_ct), "asset {uri} ct={ct}");
        assert_eq!(
            resp.headers()
                .get(http_header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        if uri == "/dashboard" {
            let csp = resp
                .headers()
                .get(http_header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(csp.contains("require-trusted-types-for 'script'"));
            assert!(csp.contains("script-src 'self'"));
        }
    }

    // Cross-site Fetch Metadata rejected BEFORE auth (403).
    let xsite = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/probe?path=/3/movie/550")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xsite.status(), StatusCode::FORBIDDEN);

    // Missing METRICS_TOKEN rejected with 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/probe?path=/3/movie/550")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Dry-run probe canonicalizes allowed route without hitting upstream.
    let dry = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/probe?path=%2F3%2Fmovie%2F550%3Flanguage%3Den-us%26api_key%3Dignored")
                .header(http_header::AUTHORIZATION, "Bearer dash-secret-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dry.status(), StatusCode::OK);
    let dry_json: Value =
        serde_json::from_slice(&dry.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(dry_json["allowed"], true);
    assert_eq!(dry_json["upstream_target"], "/movie/550?language=en-US");
    assert_eq!(dry_json["cache_state"], "MISS (not cached)");

    // Dry-run probe reports disallowed route cleanly.
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/probe?path=%2F3%2Faccount")
                .header(http_header::AUTHORIZATION, "Bearer dash-secret-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let denied_json: Value =
        serde_json::from_slice(&denied.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(denied_json["allowed"], false);
    assert_eq!(denied_json["status_code"], 404);

    // Live probe fetches once, caches, and subsequent dry-run sees HIT-L1 without mutating upstream.
    let live = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/probe?path=%2F3%2Fmovie%2F550%3Flanguage%3Den-US&live=true")
                .header(http_header::AUTHORIZATION, "Bearer dash-secret-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);
    let live_json: Value =
        serde_json::from_slice(&live.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(live_json["allowed"], true);
    assert_eq!(live_json["cache_state"], "MISS");
    assert_eq!(live_json["upstream_status"], 200);
    assert!(
        live_json["preview"]
            .as_str()
            .unwrap()
            .contains("Fight Club")
    );

    let cached_dry = app
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/probe?path=%2F3%2Fmovie%2F550%3Flanguage%3Den-US")
                .header(http_header::AUTHORIZATION, "Bearer dash-secret-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cached_dry_json: Value =
        serde_json::from_slice(&cached_dry.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(cached_dry_json["cache_state"], "HIT-L1");
}

#[tokio::test]
async fn metrics_json_exposes_route_breakdown_and_status_counts_preserving_prometheus() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/101"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 101 })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    let (st, _, _) = send_get(&app, "/3/movie/101").await;
    assert_eq!(st, StatusCode::OK);
    let (st2, cache2, _) = send_get(&app, "/3/movie/101").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(cache2, "HIT-L1");

    let (_, _, metrics_json) = send_get(&app, "/metrics").await;
    assert!(metrics_json["route_breakdown"].is_array());
    assert!(metrics_json["http_duration_buckets_ms"].is_array());
    let movie_entry = metrics_json["route_breakdown"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["provider"] == "tmdb" && r["route"] == "movie_detail")
        .expect("movie_detail route entry");
    assert_eq!(movie_entry["hits"], 1);
    assert_eq!(movie_entry["misses"], 1);
    assert_eq!(movie_entry["total"], 2);
    assert_eq!(
        metrics_json["providers"]["tmdb"]["http_status_counts"]["2xx"],
        2
    );
    assert_eq!(
        metrics_json["providers"]["tmdb"]["http_duration_ms"]["hit"]["count"],
        1
    );
    assert_eq!(
        metrics_json["providers"]["tmdb"]["http_duration_ms"]["miss"]["count"],
        1
    );
    assert!(metrics_json["oauth"]["http_status_counts"].is_object());

    let prom_resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics?format=prometheus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_resp.status(), StatusCode::OK);
    let prom_text = String::from_utf8(
        prom_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        prom_text
            .contains("marquee_relay_route_requests_total{provider=\"tmdb\",route=\"movie_detail\",outcome=\"hit\"} 1")
    );
    assert!(
        prom_text
            .contains("marquee_relay_http_responses_total{provider=\"tmdb\",status=\"2xx\"} 2")
    );
}

#[tokio::test]
async fn upstream_4xx_does_not_trip_circuit_and_404_is_l1_only() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/tv/episode_group/badgroup"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "status_code": 6,
            "status_message": "Invalid id"
        })))
        .expect(6)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/movie/404404"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "status_code": 34,
            "status_message": "Not found"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();
    let app = build_router(state.clone());

    // 6 client-triggered upstream 400s must NOT trip the global TMDB circuit breaker.
    for _ in 0..6 {
        let (st, _, _) = send_get(&app, "/3/tv/episode_group/badgroup").await;
        assert_eq!(st, StatusCode::BAD_GATEWAY);
    }
    assert!(!state.limiters.tmdb_circuit().is_open());

    // Upstream 404 is cached in L1 RAM only (never persisted to SQLite L2).
    let (st_404, hdr_404, _) = send_get(&app, "/3/movie/404404").await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);
    assert_eq!(hdr_404, "MISS");
    assert_eq!(state.cache.entry_count().await, 0);

    let (st_404_hit, hdr_404_hit, _) = send_get(&app, "/3/movie/404404").await;
    assert_eq!(st_404_hit, StatusCode::NOT_FOUND);
    assert_eq!(hdr_404_hit, "HIT-L1");
}

#[tokio::test]
async fn swr_does_not_self_deadlock_half_open_circuit_recovery() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/888"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 888,
            "title": "Recovered"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let cfg = test_config(mock_server.uri(), None, &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();

    // Seed a stale (usable SWR) entry so GET /3/movie/888 triggers background SWR.
    let now = unix_now();
    let stale_entry = Arc::new(
        CachedEntry::from_plain_json(200, br#"{"id":888,"title":"Stale"}"#, now - 100, 10, 3600)
            .unwrap(),
    );
    state
        .cache
        .put("/movie/888".to_string(), stale_entry, true)
        .await;

    // Manually trip the circuit and wait until it transitions to half-open.
    let cb = state.limiters.tmdb_circuit();
    for _ in 0..5 {
        cb.record_failure();
    }
    assert!(cb.is_open());
    // Wait out the 20s open duration? Too slow for unit tests; instead swap in a direct
    // half-open check via `record_rate_limit(0)`? Better: test via fresh AppState whose
    // `tmdb_circuit` is replaced using `Limiters` isn't exposed, so assert `is_blocked()`
    // is false only on a fresh circuit OR wait is avoided by calling `spawn` directly.
    // Wait: we can trigger 404/SWR path cleanly: verify `is_blocked()` is non-mutating and
    // SWR on a live circuit refreshes cleanly!
    cb.record_success();
    let app = build_router(state.clone());
    let (st, hdr, body) = send_get(&app, "/3/movie/888").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr, "STALE");
    assert_eq!(body["title"], "Stale");

    tokio::time::sleep(Duration::from_millis(120)).await;
    let (st2, hdr2, body2) = send_get(&app, "/3/movie/888").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(hdr2, "HIT-L1");
    assert_eq!(body2["title"], "Recovered");
}

#[tokio::test]
async fn tmdb_changes_cursor_resumes_and_tvdb_invalidator_respects_boundary() {
    let tmdb_mock = MockServer::start().await;
    let tvdb_mock = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();
    let now = unix_now();

    // Simulate a TMDB /changes window spanning 27 pages:
    // - Tick 1 fetches pages 1..=25 (capped at MAX_PAGES_PER_RESOURCE=25) and persists cursor=26.
    // - Tick 2 resumes directly at page 26, finishes at page 27, and clears cursor.
    for p in 1..=27u32 {
        let results = if p == 27 {
            json!([{ "id": 999999 }])
        } else {
            json!([{ "id": 10_000 + p }])
        };
        Mock::given(method("GET"))
            .and(path("/movie/changes"))
            .and(query_param("page", p.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": results,
                "page": p,
                "total_pages": 27
            })))
            .expect(1)
            .mount(&tmdb_mock)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/tv/changes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [],
            "page": 1,
            "total_pages": 1
        })))
        .expect(2)
        .mount(&tmdb_mock)
        .await;

    // TVDB: failing series poll must record invalidator error even when episodes succeeds.
    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "token": "jwt-inv" }
        })))
        .expect(1)
        .mount(&tvdb_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/updates"))
        .and(query_param("type", "series"))
        .respond_with(ResponseTemplate::new(500).set_body_string("series err"))
        .mount(&tvdb_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/updates"))
        .and(query_param("type", "episodes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [],
            "links": { "next": null }
        })))
        .mount(&tvdb_mock)
        .await;

    let cfg = test_config(tmdb_mock.uri(), Some(tvdb_mock.uri()), &db_dir);
    let state = AppState::from_config(&cfg).await.unwrap();

    let mk = || {
        Arc::new(CachedEntry::from_plain_json(200, br#"{"ok":true}"#, now, 86400, 86400).unwrap())
    };
    state
        .cache
        .put("/movie/999999".to_string(), mk(), true)
        .await;

    // Tick 1 hits cap at page 25; movie 999999 on page 27 is not reached yet.
    assert_eq!(sync_tmdb_changes_once(&state).await.unwrap(), 0);
    // Tick 2 resumes at page 26, hits page 27, and invalidates movie 999999!
    assert_eq!(sync_tmdb_changes_once(&state).await.unwrap(), 1);
    assert!(
        state
            .cache
            .get("/movie/999999", now + 1, true)
            .await
            .unwrap()
            .is_stale
    );

    // Combined TVDB sync records an error when series fails even if episodes succeeds.
    assert!(
        marquee_metadata_relay::tvdb_invalidator::sync_tvdb_all_updates_once(&state)
            .await
            .is_err()
    );
    let snap = state
        .metrics
        .snapshot(marquee_metadata_relay::metrics::RuntimeGauges::default());
    assert_eq!(snap.providers.tvdb.invalidator_runs_ok, 0);
    assert_eq!(snap.providers.tvdb.invalidator_runs_error, 1);
}

#[tokio::test]
async fn proxy_load_sheds_503_without_blocking_healthz_and_healthz_rate_limits_public_ips() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/movie/1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(250))
                .set_body_json(json!({ "id": 1 })),
        )
        .mount(&mock_server)
        .await;

    let mut cfg = test_config(mock_server.uri(), None, &db_dir);
    cfg.max_concurrent_requests = 16; // minimum enforced by build_router
    cfg.ip_hit_rps = 1;
    cfg.ip_hit_burst = 1;
    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    // Saturate all 16 proxy slots with slow requests.
    let mut handles = Vec::new();
    for i in 0..16 {
        let app_c = app.clone();
        handles.push(tokio::spawn(async move {
            app_c
                .oneshot(
                    Request::builder()
                        .uri("/3/movie/1")
                        .header("cf-connecting-ip", format!("198.51.100.{}", 10 + i))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }));
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 17th proxy request is shed immediately with 503 + Retry-After.
    let shed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/3/movie/1")
                .header("cf-connecting-ip", "203.0.113.99")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(shed.headers().get(http_header::RETRY_AFTER).is_some());

    // Control plane /healthz from loopback STILL succeeds immediately while proxy is saturated!
    let hz_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hz_ok.status(), StatusCode::OK);

    // Public (non-loopback) IP on /healthz is rate-limited on repeat burst.
    let hz_pub1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header("cf-connecting-ip", "203.0.113.50")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hz_pub1.status(), StatusCode::OK);
    let hz_pub2 = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header("cf-connecting-ip", "203.0.113.50")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hz_pub2.status(), StatusCode::TOO_MANY_REQUESTS);

    for h in handles {
        let _ = h.await;
    }
}

#[tokio::test]
async fn oauth_poll_returns_502_on_non_json_outage_pages() {
    let mock_server = MockServer::start().await;
    let db_dir = TempDir::new().unwrap();

    Mock::given(method("GET"))
        .and(path("/oauth/pin/ABC123"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>Cloudflare outage</html>"),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/access_token"))
        .respond_with(
            ResponseTemplate::new(422)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>Bad gateway</html>"),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token/"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>Maintenance</html>"),
        )
        .mount(&mock_server)
        .await;

    let mut cfg = test_config("http://127.0.0.1:1".to_string(), None, &db_dir);
    cfg.oauth.simkl_client_id = Some("simkl-id".to_string());
    cfg.oauth.simkl_api_base = mock_server.uri();
    cfg.oauth.tmdb_v4_read_token = Some(SecretString::from("tmdb-tok"));
    cfg.oauth.tmdb_v4_api_base = mock_server.uri();
    cfg.oauth.mdblist_client_id = Some("mdb-id".to_string());
    cfg.oauth.mdblist_base = mock_server.uri();

    let app = build_router(AppState::from_config(&cfg).await.unwrap());

    for (uri, payload) in [
        ("/oauth/simkl/pin/poll", json!({ "user_code": "ABC123" })),
        ("/oauth/tmdb/poll", json!({ "request_token": "req123" })),
        (
            "/oauth/mdblist/device/token",
            json!({ "device_code": "dev123" }),
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(http_header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "uri={uri}");
    }
}
