use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::response::{IntoResponse, Json};
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::allowlist::{AllowlistError, canonicalize_tmdb_request, canonicalize_tvdb_request};
use crate::cache::{CacheTier, CachedEntry, unix_now};
use crate::limiter::{Limiters, extract_client_ip};
use crate::routes::{AppState, probe_live_request, rate_limited_response, verify_bearer};

const MAX_PROBE_PATH_BYTES: usize = 2048;
const MAX_PREVIEW_BYTES: usize = 32 * 1024;

const STATUS_HTML_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const DASHBOARD_HTML_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'";

const DASHBOARD_HTML: &str = include_str!("assets/dashboard.html");
const DASHBOARD_CSS: &str = include_str!("assets/styles.css");
const DASHBOARD_THEME_INIT_JS: &str = include_str!("assets/theme-init.js");
const DASHBOARD_APP_JS: &str = include_str!("assets/app.js");
const DASHBOARD_FAVICON_SVG: &str = include_str!("assets/favicon.svg");

/// Returns `true` only when the caller explicitly requests HTML via `?format=html`
/// or an `Accept` header preferring `text/html` / `application/xhtml+xml` over `application/json`.
/// Missing `Accept`, `curl` (`*/*`), and `?format=json` all return `false`.
pub fn wants_html(headers: &HeaderMap, raw_query: Option<&str>) -> bool {
    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            if k == "format" {
                if v.eq_ignore_ascii_case("json") {
                    return false;
                }
                if v.eq_ignore_ascii_case("html") {
                    return true;
                }
            }
        }
    }

    let mut html_q: Option<f32> = None;
    let mut json_q: Option<f32> = None;

    for raw in headers.get_all(header::ACCEPT) {
        let Ok(val) = raw.to_str() else {
            continue;
        };
        for item in val.split(',') {
            let mut parts = item.split(';');
            let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut q: f32 = 1.0;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && let Ok(parsed) = v.trim().parse::<f32>()
                {
                    q = parsed.clamp(0.0, 1.0);
                }
            }
            if media == "text/html" || media == "application/xhtml+xml" {
                html_q = Some(html_q.map_or(q, |prev| prev.max(q)));
            } else if media == "application/json" {
                json_q = Some(json_q.map_or(q, |prev| prev.max(q)));
            }
        }
    }

    match html_q {
        Some(hq) if hq > 0.0 => hq >= json_q.unwrap_or(0.0),
        _ => false,
    }
}

fn apply_common_security_headers(headers: &mut HeaderMap, csp: Option<&'static str>) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    );
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    if let Some(policy) = csp {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(policy),
        );
    }
}

fn static_asset_response(
    content_type: &'static str,
    body: &'static str,
    csp: Option<&'static str>,
) -> Response<Body> {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    apply_common_security_headers(headers, csp);
    resp
}

pub async fn dashboard_index() -> Response<Body> {
    static_asset_response(
        "text/html; charset=utf-8",
        DASHBOARD_HTML,
        Some(DASHBOARD_HTML_CSP),
    )
}

pub async fn dashboard_css() -> Response<Body> {
    static_asset_response("text/css; charset=utf-8", DASHBOARD_CSS, None)
}

pub async fn dashboard_theme_init_js() -> Response<Body> {
    static_asset_response(
        "application/javascript; charset=utf-8",
        DASHBOARD_THEME_INIT_JS,
        None,
    )
}

pub async fn dashboard_app_js() -> Response<Body> {
    static_asset_response(
        "application/javascript; charset=utf-8",
        DASHBOARD_APP_JS,
        None,
    )
}

pub async fn dashboard_favicon_svg() -> Response<Body> {
    static_asset_response("image/svg+xml", DASHBOARD_FAVICON_SVG, None)
}

pub async fn render_status_page(state: &AppState, headers: &HeaderMap) -> Response<Body> {
    let db_ok = state.cache.health_check().await.is_ok();
    let tmdb_enabled = state.tmdb_upstream.is_some();
    let tvdb_enabled = state.tvdb_upstream.is_some();
    let tmdb_tripped = state.limiters.tmdb_circuit().is_open();
    let tvdb_tripped = state.limiters.tvdb_circuit().is_open();
    let tmdb_cooldown = state.limiters.tmdb_circuit().is_in_cooldown();
    let tvdb_cooldown = state.limiters.tvdb_circuit().is_in_cooldown();
    let uptime_secs = state.metrics.uptime_secs();
    let oauth_status = state.oauth.providers_status();
    let is_local = !headers.contains_key("cf-ray");

    let (overall_label, overall_cls) = if !db_ok {
        ("Degraded (Cache DB Unavailable)", "badge-danger")
    } else if (tmdb_enabled && tmdb_tripped) || (tvdb_enabled && tvdb_tripped) {
        ("Degraded (Upstream Circuit Tripped)", "badge-warn")
    } else {
        ("All Systems Operational", "badge-ok")
    };

    let render_provider_badge = |enabled: bool, tripped: bool, cooldown: bool| -> &'static str {
        if !enabled {
            r#"<span class="badge badge-muted">Disabled</span>"#
        } else if tripped {
            r#"<span class="badge badge-danger">TRIPPED</span>"#
        } else if cooldown {
            r#"<span class="badge badge-warn">Cooldown ACTIVE</span>"#
        } else {
            r#"<span class="badge badge-ok">HEALTHY</span>"#
        }
    };

    let tmdb_badge = render_provider_badge(tmdb_enabled, tmdb_tripped, tmdb_cooldown);
    let tvdb_badge = render_provider_badge(tvdb_enabled, tvdb_tripped, tvdb_cooldown);
    let db_badge = if db_ok {
        r#"<span class="badge badge-ok">OK</span>"#
    } else {
        r#"<span class="badge badge-danger">Unavailable</span>"#
    };

    let mut oauth_items = String::new();
    for (key, label) in [
        ("trakt", "Trakt"),
        ("tmdb", "TMDB v4"),
        ("simkl", "Simkl"),
        ("anilist", "AniList"),
        ("mal", "MyAnimeList"),
        ("mdblist", "MDBList"),
    ] {
        let active = oauth_status
            .get(key)
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let badge = if active {
            r#"<span class="badge badge-ok">Configured</span>"#
        } else {
            r#"<span class="badge badge-muted">Off</span>"#
        };
        oauth_items.push_str(&format!(
            r#"<li class="oauth-row"><span>{label}</span>{badge}</li>"#
        ));
    }

    let admin_cta = if is_local {
        r#"<a class="cta" href="/dashboard">Open Admin Dashboard →</a>"#
    } else {
        ""
    };

    let version = env!("CARGO_PKG_VERSION");
    let uptime_str = format_uptime(uptime_secs);

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Status | Marquee Metadata Relay</title>
  <style>
    :root {{
      --bg-l: #f4f6fb; --bg-d: #0b1020;
      --surf-l: #ffffff; --surf-d: #131a2e;
      --alt-l: #eef1f7; --alt-d: #1b2440;
      --brd-l: #d7deeb; --brd-d: #283454;
      --txt-l: #111827; --txt-d: #eef2ff;
      --mut-l: #4b5563; --mut-d: #9aa7c7;
      --brand-l: #4f46e5; --brand-d: #818cf8;
      --brand-fg-l: #ffffff; --brand-fg-d: #0b1020;
      --ok-l: #047857; --ok-d: #34d399;
      --ok-bg-l: #d1fae5; --ok-bg-d: #064e3b;
      --warn-l: #b45309; --warn-d: #fbbf24;
      --warn-bg-l: #fef3c7; --warn-bg-d: #451a03;
      --bad-l: #b91c1c; --bad-d: #f87171;
      --bad-bg-l: #fee2e2; --bad-bg-d: #450a0a;

      --bg: var(--bg-l); --surf: var(--surf-l); --alt: var(--alt-l);
      --brd: var(--brd-l); --txt: var(--txt-l); --mut: var(--mut-l);
      --brand: var(--brand-l); --brand-fg: var(--brand-fg-l);
      --ok: var(--ok-l); --ok-bg: var(--ok-bg-l);
      --warn: var(--warn-l); --warn-bg: var(--warn-bg-l);
      --bad: var(--bad-l); --bad-bg: var(--bad-bg-l);
      @media (prefers-color-scheme: dark) {{
        --bg: var(--bg-d); --surf: var(--surf-d); --alt: var(--alt-d);
        --brd: var(--brd-d); --txt: var(--txt-d); --mut: var(--mut-d);
        --brand: var(--brand-d); --brand-fg: var(--brand-fg-d);
        --ok: var(--ok-d); --ok-bg: var(--ok-bg-d);
        --warn: var(--warn-d); --warn-bg: var(--warn-bg-d);
        --bad: var(--bad-d); --bad-bg: var(--bad-bg-d);
      }}
      @supports (color: light-dark(white, black)) {{
        --bg: light-dark(var(--bg-l), var(--bg-d));
        --surf: light-dark(var(--surf-l), var(--surf-d));
        --alt: light-dark(var(--alt-l), var(--alt-d));
        --brd: light-dark(var(--brd-l), var(--brd-d));
        --txt: light-dark(var(--txt-l), var(--txt-d));
        --mut: light-dark(var(--mut-l), var(--mut-d));
        --brand: light-dark(var(--brand-l), var(--brand-d));
        --brand-fg: light-dark(var(--brand-fg-l), var(--brand-fg-d));
        --ok: light-dark(var(--ok-l), var(--ok-d));
        --ok-bg: light-dark(var(--ok-bg-l), var(--ok-bg-d));
        --warn: light-dark(var(--warn-l), var(--warn-d));
        --warn-bg: light-dark(var(--warn-bg-l), var(--warn-bg-d));
        --bad: light-dark(var(--bad-l), var(--bad-d));
        --bad-bg: light-dark(var(--bad-bg-l), var(--bad-bg-d));
      }}
      color-scheme: light dark;
    }}
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--txt);
      line-height: 1.5;
      min-block-size: 100vh;
      display: flex;
      flex-direction: column;
    }}
    header {{
      background: var(--surf);
      border-block-end: 1px solid var(--brd);
    }}
    .wrap {{
      max-inline-size: 920px;
      inline-size: 100%;
      margin-inline: auto;
      padding: 1.1rem 1.25rem;
    }}
    .hdr-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }}
    h1 {{ margin: 0; font-size: 1.25rem; letter-spacing: -0.01em; }}
    h2 {{ margin: 0 0 0.75rem; font-size: 0.95rem; font-weight: 700; }}
    .sub {{ margin: 0; font-size: 0.85rem; color: var(--mut); }}
    main {{ flex: 1; display: flex; flex-direction: column; gap: 1rem; }}
    .card {{
      background: var(--surf);
      border: 1px solid var(--brd);
      border-radius: 12px;
      padding: 1.1rem 1.25rem;
    }}
    .hero {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.85rem;
    }}
    .stat-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      padding: 0.6rem 0.75rem;
      border-radius: 8px;
      background: var(--alt);
      font-weight: 600;
      font-size: 0.9rem;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      padding: 0.18rem 0.6rem;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 700;
      white-space: nowrap;
    }}
    .badge-ok {{ background: var(--ok-bg); color: var(--ok); }}
    .badge-warn {{ background: var(--warn-bg); color: var(--warn); }}
    .badge-danger {{ background: var(--bad-bg); color: var(--bad); }}
    .badge-muted {{ background: var(--alt); color: var(--mut); border: 1px solid var(--brd); }}
    .oauth-list {{
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 0.55rem;
    }}
    .oauth-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      padding: 0.5rem 0.75rem;
      border-radius: 8px;
      background: var(--alt);
      font-size: 0.88rem;
      font-weight: 600;
    }}
    .ep-list {{
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
      font-size: 0.86rem;
    }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      background: var(--alt);
      padding: 0.12rem 0.4rem;
      border-radius: 6px;
      font-size: 0.82rem;
    }}
    .cta {{
      display: inline-flex;
      align-items: center;
      padding: 0.5rem 0.9rem;
      border-radius: 8px;
      background: var(--brand);
      color: var(--brand-fg);
      font-weight: 600;
      font-size: 0.88rem;
      text-decoration: none;
    }}
    .cta:focus-visible, a:focus-visible {{
      outline: 2px solid var(--brand);
      outline-offset: 2px;
    }}
    footer {{
      border-block-start: 1px solid var(--brd);
      background: var(--surf);
      font-size: 0.8rem;
      color: var(--mut);
    }}
    footer a {{ color: var(--brand); }}
    footer p {{ margin: 0; }}
  </style>
</head>
<body>
  <header>
    <div class="wrap hdr-row">
      <div class="brand">
        <svg width="32" height="32" viewBox="0 0 32 32" aria-hidden="true">
          <rect width="32" height="32" rx="8" fill="#4f46e5"/>
          <path d="M7.5 22.5v-13h3.2l5.3 7.6 5.3-7.6h3.2v13h-3.1v-7.7l-4.2 5.9h-2.4l-4.2-5.9v7.7z" fill="#fff"/>
          <circle cx="25.5" cy="6.5" r="2.5" fill="#34d399"/>
        </svg>
        <div>
          <h1>Marquee Metadata Relay</h1>
          <p class="sub">v{version} · Uptime {uptime_str}</p>
        </div>
      </div>
      {admin_cta}
    </div>
  </header>

  <main class="wrap">
    <section class="card hero" aria-label="Overall service status">
      <div>
        <h2>Service Status</h2>
        <p class="sub">Caching, rate-limited TMDB v3 &amp; TheTVDB v4 proxy with privacy-preserving OAuth broker.</p>
      </div>
      <span class="badge {overall_cls}">{overall_label}</span>
    </section>

    <section class="card" aria-label="Core subsystem health">
      <h2>Core Subsystems</h2>
      <div class="grid">
        <div class="stat-row"><span>TMDB v3 Upstream</span>{tmdb_badge}</div>
        <div class="stat-row"><span>TheTVDB v4 Upstream</span>{tvdb_badge}</div>
        <div class="stat-row"><span>SQLite L2 Cache</span>{db_badge}</div>
      </div>
    </section>

    <section class="card" aria-label="OAuth broker capability status">
      <h2>OAuth Broker Providers</h2>
      <ul class="oauth-list">{oauth_items}</ul>
    </section>

    <section class="card" aria-label="Public API endpoints">
      <h2>API Endpoints</h2>
      <ul class="ep-list">
        <li><code>GET /?format=json</code> — Service metadata and configured provider capabilities (default for API clients)</li>
        <li><code>GET /healthz</code> — Health check including SQLite L2 connectivity</li>
        <li><code>GET /3/*</code> — Allowlisted read-only TMDB v3 metadata proxy</li>
        <li><code>GET /v4/*</code> — Allowlisted read-only TheTVDB v4 metadata proxy</li>
        <li><code>GET /oauth/providers</code> — Configured OAuth broker provider discovery</li>
      </ul>
    </section>
  </main>

  <footer>
    <div class="wrap">
      <p>This product uses the TMDB API but is not endorsed or certified by TMDB. TV series metadata and artwork provided by <a href="https://thetvdb.com/" rel="noopener noreferrer">TheTVDB</a>.</p>
    </div>
  </footer>
</body>
</html>
"##
    );

    let mut resp = Response::new(Body::from(html));
    *resp.status_mut() = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let resp_headers = resp.headers_mut();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp_headers.insert(header::VARY, HeaderValue::from_static("Accept"));
    apply_common_security_headers(resp_headers, Some(STATUS_HTML_CSP));
    resp
}

fn format_uptime(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let m = secs / 60;
    if m < 60 {
        return format!("{m}m {}s", secs % 60);
    }
    let h = m / 60;
    if h < 24 {
        return format!("{h}h {}m", m % 60);
    }
    let d = h / 24;
    format!("{d}d {}h", h % 24)
}

fn probe_json(status: StatusCode, body: Value) -> Response<Body> {
    let mut resp = (status, Json(body)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::VARY,
        HeaderValue::from_static("Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site"),
    );
    apply_common_security_headers(headers, None);
    resp
}

fn truncate_utf8_preview(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

async fn entry_preview(entry: &Arc<CachedEntry>) -> (String, bool) {
    match CachedEntry::decompress_body_async(entry).await {
        Ok(bytes) => {
            let s = String::from_utf8_lossy(&bytes);
            truncate_utf8_preview(&s, MAX_PREVIEW_BYTES)
        }
        Err(e) => (format!("(decompress error: {e})"), false),
    }
}

pub async fn dashboard_probe(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response<Body> {
    // Reject cross-site Fetch Metadata before auth so we don't leak token state.
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site.eq_ignore_ascii_case("cross-site")
    {
        return probe_json(
            StatusCode::FORBIDDEN,
            json!({ "allowed": false, "status_code": 403, "error": "Cross-site probe forbidden" }),
        );
    }

    let client_ip = extract_client_ip(
        &headers,
        peer.map(|Extension(c)| c.0),
        state.trust_cf_header,
        state.trust_xff_header,
    );
    if !state.limiters.check_ip_hit(client_ip) {
        let mut resp = rate_limited_response(Limiters::jittered_retry_after(1));
        resp.headers_mut().insert(
            header::VARY,
            HeaderValue::from_static("Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site"),
        );
        return resp;
    }

    if let Some(ref expected) = state.metrics_token
        && !verify_bearer(&headers, expected)
    {
        return probe_json(
            StatusCode::UNAUTHORIZED,
            json!({ "allowed": false, "status_code": 401, "error": "Invalid or missing METRICS_TOKEN" }),
        );
    }

    let started = Instant::now();
    let mut target_path: Option<String> = None;
    let mut live = false;

    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            match k.as_ref() {
                "path" => target_path = Some(v.into_owned()),
                "live" => {
                    live = v.eq_ignore_ascii_case("true") || v == "1";
                }
                _ => {}
            }
        }
    }

    let Some(raw_target) = target_path.map(|s| s.trim().to_string()) else {
        return probe_json(
            StatusCode::BAD_REQUEST,
            json!({ "allowed": false, "status_code": 400, "error": "Missing required query parameter: path" }),
        );
    };
    if raw_target.len() > MAX_PROBE_PATH_BYTES {
        return probe_json(
            StatusCode::BAD_REQUEST,
            json!({ "allowed": false, "status_code": 400, "error": "Probe path exceeds maximum length" }),
        );
    }

    let (path_only, query_only) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target.as_str(), None),
    };

    let (provider, is_tvdb, stripped_path) = if let Some(rest) = path_only.strip_prefix("/3/") {
        ("tmdb", false, rest)
    } else if let Some(rest) = path_only.strip_prefix("/v4/") {
        ("tvdb", true, rest)
    } else {
        return probe_json(
            StatusCode::OK,
            json!({
                "allowed": false,
                "status_code": 400,
                "error": "Path must start with /3/ (TMDB) or /v4/ (TVDB)",
                "elapsed_ms": started.elapsed().as_millis() as u64,
            }),
        );
    };

    let canonical_res = if is_tvdb {
        canonicalize_tvdb_request(stripped_path, query_only)
    } else {
        canonicalize_tmdb_request(stripped_path, query_only)
    };

    let canonical = match canonical_res {
        Ok(c) => c,
        Err(AllowlistError::NotFound(msg)) => {
            return probe_json(
                StatusCode::OK,
                json!({
                    "allowed": false,
                    "provider": provider,
                    "status_code": 404,
                    "error": msg,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
            );
        }
        Err(AllowlistError::BadRequest(msg)) => {
            return probe_json(
                StatusCode::OK,
                json!({
                    "allowed": false,
                    "provider": provider,
                    "status_code": 400,
                    "error": msg,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
            );
        }
    };

    let upstream_target = if canonical.query_pairs.is_empty() {
        canonical.upstream_path.clone()
    } else {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &canonical.query_pairs {
            ser.append_pair(k, v);
        }
        format!("{}?{}", canonical.upstream_path, ser.finish())
    };
    let policy_str = format!(
        "fresh={}s, swr={}s, edge={}s, l2={}",
        canonical.policy.fresh_ttl_secs,
        canonical.policy.swr_ttl_secs,
        canonical.policy.edge_s_maxage_secs,
        canonical.policy.persist_l2
    );

    if live {
        let enabled = if is_tvdb {
            state.tvdb_upstream.is_some()
        } else {
            state.tmdb_upstream.is_some()
        };
        if !enabled {
            return probe_json(
                StatusCode::OK,
                json!({
                    "allowed": true,
                    "provider": provider,
                    "route_family": canonical.route_family.as_str(),
                    "cache_key": canonical.cache_key,
                    "upstream_target": upstream_target,
                    "policy": policy_str,
                    "status_code": 503,
                    "error": format!("{} upstream is not configured on this instance", provider.to_uppercase()),
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
            );
        }

        match probe_live_request(&state, is_tvdb, &canonical).await {
            Ok((entry, cache_state)) => {
                let now = unix_now();
                let (preview, truncated) = entry_preview(&entry).await;
                probe_json(
                    StatusCode::OK,
                    json!({
                        "allowed": true,
                        "provider": provider,
                        "route_family": canonical.route_family.as_str(),
                        "cache_key": canonical.cache_key,
                        "upstream_target": upstream_target,
                        "policy": policy_str,
                        "cache_state": cache_state,
                        "upstream_status": entry.status_code,
                        "remaining_fresh_secs": entry.remaining_fresh_secs(now),
                        "etag": entry.etag(),
                        "gzip_bytes": entry.body_gzip.len(),
                        "preview": preview,
                        "preview_truncated": truncated,
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                    }),
                )
            }
            Err((status, msg)) => probe_json(
                StatusCode::OK,
                json!({
                    "allowed": true,
                    "provider": provider,
                    "route_family": canonical.route_family.as_str(),
                    "cache_key": canonical.cache_key,
                    "upstream_target": upstream_target,
                    "policy": policy_str,
                    "status_code": status.as_u16(),
                    "error": msg,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
            ),
        }
    } else {
        let now = unix_now();
        if let Some(hit) = state
            .cache
            .peek(&canonical.cache_key, now, canonical.policy.persist_l2)
            .await
        {
            let state_label = match (hit.tier, hit.is_stale) {
                (CacheTier::L1, false) => "HIT-L1",
                (CacheTier::L2, false) => "HIT-L2",
                (CacheTier::L1, true) => "STALE-L1",
                (CacheTier::L2, true) => "STALE-L2",
            };
            let (preview, truncated) = entry_preview(&hit.entry).await;
            probe_json(
                StatusCode::OK,
                json!({
                    "allowed": true,
                    "provider": provider,
                    "route_family": canonical.route_family.as_str(),
                    "cache_key": canonical.cache_key,
                    "upstream_target": upstream_target,
                    "policy": policy_str,
                    "cache_state": state_label,
                    "upstream_status": hit.entry.status_code,
                    "remaining_fresh_secs": hit.entry.remaining_fresh_secs(now),
                    "etag": hit.entry.etag(),
                    "gzip_bytes": hit.entry.body_gzip.len(),
                    "preview": preview,
                    "preview_truncated": truncated,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
            )
        } else {
            let stale_if_error_available = if canonical.policy.persist_l2 {
                state
                    .cache
                    .get_stale_fallback(&canonical.cache_key)
                    .await
                    .is_some()
            } else {
                false
            };
            probe_json(
                StatusCode::OK,
                json!({
                    "allowed": true,
                    "provider": provider,
                    "route_family": canonical.route_family.as_str(),
                    "cache_key": canonical.cache_key,
                    "upstream_target": upstream_target,
                    "policy": policy_str,
                    "cache_state": if stale_if_error_available { "MISS (STALE-IF-ERROR available in L2)" } else { "MISS (not cached)" },
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_negotiation_prefers_json_unless_html_requested() {
        let empty = HeaderMap::new();
        assert!(!wants_html(&empty, None));
        assert!(wants_html(&empty, Some("format=html")));
        assert!(!wants_html(&empty, Some("format=json")));

        let mut curl = HeaderMap::new();
        curl.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
        assert!(!wants_html(&curl, None));

        let mut json_only = HeaderMap::new();
        json_only.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(!wants_html(&json_only, None));

        let mut browser = HeaderMap::new();
        browser.insert(
            header::ACCEPT,
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
        );
        assert!(wants_html(&browser, None));
        // Explicit ?format=json overrides browser Accept header.
        assert!(!wants_html(&browser, Some("format=json")));

        let mut json_preferred = HeaderMap::new();
        json_preferred.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json;q=1.0, text/html;q=0.5"),
        );
        assert!(!wants_html(&json_preferred, None));
    }

    #[test]
    fn truncates_utf8_preview_safely_at_char_boundary() {
        let s = "hello 🌍 world";
        let (out, truncated) = truncate_utf8_preview(s, 8);
        assert!(truncated);
        assert_eq!(out, "hello ");

        let (full, not_truncated) = truncate_utf8_preview("abc", 10);
        assert!(!not_truncated);
        assert_eq!(full, "abc");
    }
}
