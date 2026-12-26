use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use anyhow::Result;
use serde::Deserialize;
use tracing::{debug, info};

use crate::allowlist::{CachePolicy, CanonicalRequest, RouteFamily};
use crate::cache::unix_now;
use crate::metrics::Metrics;
use crate::routes::AppState;
use crate::upstream::classify_upstream_error;

const META_TVDB_UPDATES_SINCE: &str = "tvdb_updates_since";
const META_TVDB_EPISODE_UPDATES_SINCE: &str = "tvdb_episode_updates_since";
const TVDB_UPDATES_LOOKBACK_SECS: i64 = 900;
const TVDB_UPDATES_MAX_REPLAY_SECS: i64 = 7 * 24 * 3600;
const MAX_INVALIDATIONS_PER_TICK: usize = 2000;
const MAX_PAGES_PER_TICK: u32 = 10;

#[derive(Deserialize)]
struct TvdbUpdatesResponse {
    data: Option<Vec<TvdbUpdateItem>>,
    links: Option<TvdbLinks>,
}

#[derive(Deserialize)]
struct TvdbLinks {
    next: Option<String>,
}

#[derive(Deserialize)]
struct TvdbUpdateItem {
    #[serde(rename = "recordId")]
    record_id: Option<i64>,
    #[serde(rename = "seriesId")]
    series_id: Option<i64>,
    #[serde(rename = "timeStamp")]
    timestamp: Option<i64>,
}

/// Polls TVDB `/v4/updates?type=series` across paginated pages since the persisted watermark
/// and marks matching `tvdb:/series/{id}/*` cache entries stale in a single SQLite transaction.
pub async fn sync_tvdb_updates_once(state: &AppState) -> Result<u64> {
    sync_tvdb_updates_for_type(state, "series", META_TVDB_UPDATES_SINCE).await
}

/// Polls TVDB `/v4/updates?type=episodes` and invalidates parent `tvdb:/series/{seriesId}/*`
/// cache entries when TVDB includes `seriesId` on episode update records.
pub async fn sync_tvdb_episode_updates_once(state: &AppState) -> Result<u64> {
    sync_tvdb_updates_for_type(state, "episodes", META_TVDB_EPISODE_UPDATES_SINCE).await
}

async fn sync_tvdb_updates_for_type(
    state: &AppState,
    entity_type: &str,
    meta_key: &str,
) -> Result<u64> {
    let res = sync_tvdb_updates_for_type_inner(state, entity_type, meta_key).await;
    match &res {
        Ok(_) => state.metrics.tvdb.record_invalidator_ok(unix_now()),
        Err(_) => state.metrics.tvdb.record_invalidator_error(),
    }
    res
}

async fn sync_tvdb_updates_for_type_inner(
    state: &AppState,
    entity_type: &str,
    meta_key: &str,
) -> Result<u64> {
    let Some(ref tvdb) = state.tvdb_upstream else {
        return Ok(0);
    };

    if state.limiters.tvdb_circuit().check_allowed().is_err() {
        debug!(
            entity_type,
            "Skipping TVDB updates sync: circuit/cooldown active"
        );
        return Ok(0);
    }

    let now = unix_now();
    let default_since = now.saturating_sub(TVDB_UPDATES_LOOKBACK_SECS);
    let persisted = state
        .cache
        .get_meta(meta_key)
        .await?
        .and_then(|s| s.parse::<i64>().ok());
    let since = persisted.unwrap_or(default_since).clamp(
        now.saturating_sub(TVDB_UPDATES_MAX_REPLAY_SECS),
        now.saturating_sub(60),
    );
    let bucketed_since = (since / 900) * 900;

    let mut series_ids = BTreeSet::new();
    let mut max_seen_ts: Option<i64> = None;
    let mut exhausted = false;
    let mut pages_fetched = 0u32;

    for page in 0..MAX_PAGES_PER_TICK {
        let Some(_permit) = state.limiters.acquire_tvdb_upstream_swr().await else {
            debug!(
                entity_type,
                page, "Pausing TVDB updates sync tick: upstream concurrency busy"
            );
            break;
        };

        if state.limiters.tvdb_quota().try_consume(unix_now()).is_err() {
            debug!(
                entity_type,
                page, "Pausing TVDB updates sync tick: daily TVDB quota exhausted"
            );
            break;
        }

        let req = CanonicalRequest {
            upstream_path: "/updates".to_string(),
            query_pairs: vec![
                ("page".to_string(), page.to_string()),
                ("since".to_string(), bucketed_since.to_string()),
                ("type".to_string(), entity_type.to_string()),
            ],
            cache_key: format!(
                "tvdb:/updates?page={page}&since={bucketed_since}&type={entity_type}"
            ),
            policy: CachePolicy::UPDATES_15M,
            route_family: RouteFamily::Updates,
        };

        Metrics::inc(&state.metrics.tvdb.upstream_requests);
        let resp = match tvdb.fetch(&req).await {
            Ok(r) => {
                state.limiters.tvdb_circuit().record_success();
                r
            }
            Err(e) => {
                state
                    .metrics
                    .tvdb
                    .record_upstream_error(classify_upstream_error(&e));
                state.limiters.tvdb_circuit().record_failure();
                return Err(e);
            }
        };

        pages_fetched += 1;
        if resp.status_code != 200 {
            break;
        }

        let parsed: TvdbUpdatesResponse = serde_json::from_slice(&resp.body)?;
        let items = parsed.data.unwrap_or_default();
        let has_next = parsed
            .links
            .and_then(|l| l.next)
            .is_some_and(|n| !n.trim().is_empty());

        let mut hit_id_cap = false;
        for item in &items {
            if let Some(ts) = item.timestamp
                && ts <= now
            {
                max_seen_ts = Some(max_seen_ts.map_or(ts, |prev| prev.max(ts)));
                // Flooring `bucketed_since` to 15-minute UTC boundaries can return older items
                // already processed in the previous tick; skip anything at or before our watermark.
                if persisted.is_some() && ts <= since {
                    continue;
                }
            }
            let target_series_id = if entity_type == "series" {
                item.record_id
            } else {
                item.series_id
            };
            if let Some(id) = target_series_id
                && id > 0
            {
                if series_ids.len() >= MAX_INVALIDATIONS_PER_TICK && !series_ids.contains(&id) {
                    hit_id_cap = true;
                    break;
                }
                series_ids.insert(id);
            }
        }

        if hit_id_cap || !has_next || items.is_empty() {
            exhausted = !hit_id_cap && (!has_next || items.is_empty());
            break;
        }
    }

    let ranges: Vec<(String, String)> = series_ids
        .iter()
        .map(|series_id| {
            // ASCII '/' (47) + 1 == '0' (48), so `[.../id/, .../id0)` is an exact PK prefix range scan.
            (
                format!("tvdb:/series/{series_id}/"),
                format!("tvdb:/series/{series_id}0"),
            )
        })
        .collect();

    let invalidated = state.cache.mark_prefixes_stale(&ranges).await?;

    // Only advance watermark all the way to `now - 60` when every page was exhausted;
    // if capped mid-stream, advance at most to the highest processed timestamp so later updates are never skipped.
    let next_watermark = if exhausted {
        Some(
            max_seen_ts
                .unwrap_or(now.saturating_sub(60))
                .max(now.saturating_sub(60)),
        )
    } else {
        max_seen_ts.filter(|&ts| ts > since)
    };
    if let Some(wm) = next_watermark {
        state.cache.set_meta(meta_key, &wm.to_string()).await?;
    }

    if invalidated > 0 {
        state
            .metrics
            .tvdb_updates_invalidated
            .fetch_add(invalidated, Ordering::Relaxed);
        info!(
            entity_type,
            pages_fetched,
            exhausted,
            updated_series = series_ids.len(),
            invalidated_entries = invalidated,
            "Marked updated TVDB series cache entries stale from /v4/updates"
        );
    } else {
        debug!(
            entity_type,
            pages_fetched,
            exhausted,
            updated_series = series_ids.len(),
            "TVDB /v4/updates sync completed with 0 cached entries affected"
        );
    }

    Ok(invalidated)
}
