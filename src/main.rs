use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use marquee_metadata_relay::cache::unix_now;
use marquee_metadata_relay::config::Config;
use marquee_metadata_relay::routes::{AppState, build_router};
use marquee_metadata_relay::tvdb_invalidator::sync_tvdb_updates_once;

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = Config::from_env()?;
    init_tracing(cfg.log_json);

    let state = AppState::from_config(&cfg).await?;
    let cancel = CancellationToken::new();

    // Spawn periodic L2 cache pruning, batched last_hit_at flusher, & per-IP limiter cleanup task.
    let maint_state = state.clone();
    let maint_cancel = cancel.clone();
    let prune_interval = cfg.prune_interval;
    let maint_handle = tokio::spawn(async move {
        let mut prune_ticker = tokio::time::interval(prune_interval);
        prune_ticker.tick().await; // skip immediate tick
        let mut touch_ticker = tokio::time::interval(Duration::from_secs(60));
        touch_ticker.tick().await; // skip immediate tick
        loop {
            tokio::select! {
                _ = maint_cancel.cancelled() => break,
                _ = touch_ticker.tick() => {
                    maint_state.cache.flush_pending_touches().await;
                }
                _ = prune_ticker.tick() => {
                    maint_state.limiters.retain_recent();
                    maint_state.cache.flush_pending_touches().await;
                    if let Err(e) = maint_state.cache.prune(unix_now()).await {
                        warn!(error = %e, "L2 cache prune failed");
                    }
                }
            }
        }
    });

    // Optional background TVDB /v4/updates?type=series poller that marks changed series stale.
    let tvdb_sync_handle = if cfg.tvdb_api_key.is_some()
        && !cfg.tvdb_sync_updates_interval.is_zero()
    {
        let sync_state = state.clone();
        let sync_cancel = cancel.clone();
        let sync_interval = cfg.tvdb_sync_updates_interval.max(Duration::from_secs(60));
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sync_interval);
            ticker.tick().await; // skip immediate tick on startup
            loop {
                tokio::select! {
                    _ = sync_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(e) = sync_tvdb_updates_once(&sync_state).await {
                            warn!(error = %e, "Background TVDB /updates invalidation poll failed");
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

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
        tvdb_updates_sync_secs = cfg.tvdb_sync_updates_interval.as_secs(),
        private_mode = cfg.relay_auth_token.is_some(),
        "marquee-metadata-relay listening"
    );

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(cancel.clone()))
    .await
    .context("HTTP server error")?;

    cancel.cancel();
    let _ = maint_handle.await;
    if let Some(h) = tvdb_sync_handle {
        let _ = h.await;
    }
    state.shutdown().await;
    info!("marquee-metadata-relay shut down cleanly");
    Ok(())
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
