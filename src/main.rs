use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::ConnectInfo;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as HttpServerBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

use marquee_metadata_relay::cache::unix_now;
use marquee_metadata_relay::config::Config;
use marquee_metadata_relay::routes::{AppState, build_router};
use marquee_metadata_relay::tmdb_invalidator::sync_tmdb_changes_once;
use marquee_metadata_relay::tvdb_invalidator::sync_tvdb_all_updates_once;

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().any(|a| a == "--healthcheck") {
        std::process::exit(run_healthcheck().await);
    }

    let cfg = Config::from_env()?;
    init_tracing(cfg.log_json);

    if cfg.trust_cf_header && !cfg.bind_addr.ip().is_loopback() {
        warn!(
            bind_addr = %cfg.bind_addr,
            "TRUST_CF_HEADER=true on a non-loopback bind address: ensure ingress is restricted to Cloudflare Tunnel / proxy so CF-Connecting-IP cannot be spoofed"
        );
    }
    if cfg.metrics_token.is_none() && !cfg.bind_addr.ip().is_loopback() {
        warn!(
            "METRICS_TOKEN is unset; /metrics is accessible without authentication (set METRICS_TOKEN for public tunnels)"
        );
    }

    let state = AppState::from_config(&cfg).await?;
    let cancel = CancellationToken::new();

    // Spawn periodic L2 cache pruning, 60s batched last_hit_at flusher, & 60s per-IP limiter cleanup task.
    let maint_state = state.clone();
    let maint_cancel = cancel.clone();
    let prune_interval = cfg.prune_interval;
    let maint_handle = tokio::spawn(async move {
        let mut prune_ticker = tokio::time::interval(prune_interval);
        prune_ticker.tick().await; // skip immediate tick
        let mut fast_ticker = tokio::time::interval(Duration::from_secs(60));
        fast_ticker.tick().await; // skip immediate tick
        loop {
            tokio::select! {
                _ = maint_cancel.cancelled() => break,
                _ = fast_ticker.tick() => {
                    maint_state.limiters.retain_recent();
                    maint_state.oauth.cleanup();
                    maint_state.cache.flush_pending_touches().await;
                }
                _ = prune_ticker.tick() => {
                    maint_state.limiters.retain_recent();
                    maint_state.oauth.cleanup();
                    maint_state.cache.flush_pending_touches().await;
                    if let Err(e) = maint_state.cache.prune(unix_now()).await {
                        warn!(error = %e, "L2 cache prune failed");
                    }
                }
            }
        }
    });

    // Optional background TVDB `/v4/updates` poller (series + episodes) that marks changed series stale.
    let tvdb_sync_interval =
        if cfg.tvdb_api_key.is_some() && !cfg.tvdb_sync_updates_interval.is_zero() {
            Some(cfg.tvdb_sync_updates_interval.max(Duration::from_secs(60)))
        } else {
            None
        };
    let tvdb_sync_handle = tvdb_sync_interval.map(|sync_interval| {
        let sync_state = state.clone();
        let sync_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sync_interval);
            ticker.tick().await; // skip immediate tick on startup
            loop {
                tokio::select! {
                    _ = sync_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(e) = sync_tvdb_all_updates_once(&sync_state).await {
                            warn!(error = %e, "Background TVDB /updates invalidation poll failed");
                        }
                    }
                }
            }
        })
    });

    // Optional background TMDB `/3/movie/changes` & `/3/tv/changes` poller.
    let tmdb_sync_interval =
        if cfg.tmdb_api_token.is_some() && !cfg.tmdb_sync_changes_interval.is_zero() {
            Some(cfg.tmdb_sync_changes_interval.max(Duration::from_secs(300)))
        } else {
            None
        };
    let tmdb_sync_handle = tmdb_sync_interval.map(|sync_interval| {
        let sync_state = state.clone();
        let sync_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sync_interval);
            ticker.tick().await; // skip immediate tick on startup
            loop {
                tokio::select! {
                    _ = sync_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(e) = sync_tmdb_changes_once(&sync_state).await {
                            warn!(error = %e, "Background TMDB /changes invalidation poll failed");
                        }
                    }
                }
            }
        })
    });

    let router = build_router(state.clone());
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .with_context(|| format!("Failed to bind to {}", cfg.bind_addr))?;

    info!(
        bind_addr = %cfg.bind_addr,
        cache_db = %cfg.cache_db_path.display(),
        tmdb_enabled = cfg.tmdb_api_token.is_some(),
        tvdb_enabled = cfg.tvdb_api_key.is_some(),
        tmdb_upstream_rps = cfg.upstream_rps,
        tvdb_upstream_rps = cfg.tvdb_upstream_rps,
        tmdb_daily_quota = cfg.tmdb_daily_quota,
        tvdb_daily_quota = cfg.tvdb_daily_quota,
        max_concurrent_requests = cfg.max_concurrent_requests,
        block_browser_hotlink = cfg.block_browser_hotlink,
        require_user_agent_prefix = cfg.require_user_agent_prefix.as_deref().unwrap_or(""),
        tvdb_updates_sync_secs = tvdb_sync_interval.map_or(0, |d| d.as_secs()),
        tmdb_changes_sync_secs = tmdb_sync_interval.map_or(0, |d| d.as_secs()),
        private_mode = cfg.relay_auth_token.is_some(),
        oauth_trakt = cfg.oauth.trakt_client_id.is_some(),
        oauth_tmdb = cfg.oauth.tmdb_v4_read_token.is_some(),
        oauth_simkl = cfg.oauth.simkl_client_id.is_some(),
        oauth_anilist = cfg.oauth.anilist_client_id.is_some() && cfg.oauth.anilist_client_secret.is_some(),
        oauth_mal = cfg.oauth.mal_client_id.is_some() && cfg.oauth.mal_client_secret.is_some(),
        oauth_mdblist = cfg.oauth.mdblist_client_id.is_some(),
        "marquee-metadata-relay listening"
    );

    serve_http(listener, router, shutdown_signal(cancel.clone())).await?;

    cancel.cancel();
    let _ = maint_handle.await;
    if let Some(h) = tvdb_sync_handle {
        let _ = h.await;
    }
    if let Some(h) = tmdb_sync_handle {
        let _ = h.await;
    }
    state.shutdown().await;
    info!("marquee-metadata-relay shut down cleanly");
    Ok(())
}

/// Serves HTTP/1.1 & HTTP/2 connections with `tcp_nodelay`, a 10-second HTTP/1 header read
/// timeout (protecting against slow-header stalls), `ConnectInfo<SocketAddr>`, and bounded
/// graceful shutdown draining.
async fn serve_http(
    listener: TcpListener,
    router: Router,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "TCP accept error");
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let router_clone = router.clone();
                let service = TowerToHyperService::new(
                    router_clone.map_request(move |mut req: hyper::Request<Incoming>| {
                        req.extensions_mut().insert(ConnectInfo(remote_addr));
                        req.map(axum::body::Body::new)
                    }),
                );
                let mut http_builder = HttpServerBuilder::new(TokioExecutor::new());
                http_builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .keep_alive(true);
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    let conn = http_builder.serve_connection(io, service);
                    if let Err(err) = watcher.watch(conn).await {
                        debug!(error = %err, "HTTP connection closed with error");
                    }
                });
            }
        }
    }

    if tokio::time::timeout(Duration::from_secs(10), graceful.shutdown())
        .await
        .is_err()
    {
        warn!("Timed out waiting for active HTTP connections to drain");
    }
    Ok(())
}

/// Built-in container healthcheck (`marquee-metadata-relay --healthcheck`) so the runtime
/// Docker image does not require `curl`.
async fn run_healthcheck() -> i32 {
    let (host, port) = std::env::var("BIND_ADDR")
        .ok()
        .and_then(|raw| raw.trim().parse::<SocketAddr>().ok())
        .map(|addr| {
            let host = match addr.ip() {
                IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) if v6.is_unspecified() => "[::1]".to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            (host, addr.port())
        })
        .unwrap_or_else(|| ("127.0.0.1".to_string(), 8080));
    let url = format!("http://{host}:{port}/healthz");
    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(_) => return 1,
    };
    match client.get(url).send().await {
        Ok(resp) if resp.status().is_success() => 0,
        _ => 1,
    }
}

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("marquee_metadata_relay=info,tower_http=info"));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal(cancel: CancellationToken) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("Shutdown signal received, draining...");
    cancel.cancel();
}
