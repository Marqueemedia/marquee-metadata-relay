use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use anyhow::Result;
use serde::Deserialize;
use tracing::{debug, info};

use crate::allowlist::{CachePolicy, CanonicalRequest};
use crate::cache::unix_now;
use crate::metrics::Metrics;
use crate::routes::AppState;

const META_TVDB_UPDATES_SINCE: &str = "tvdb_updates_since";
const TVDB_UPDATES_LOOKBACK_SECS: i64 = 900;
const TVDB_UPDATES_MAX_REPLAY_SECS: i64 = 7 * 24 * 3600;
const MAX_INVALIDATIONS_PER_TICK: usize = 500;

#[derive(Deserialize)]
struct TvdbUpdatesResponse {
    data: Option<Vec<TvdbUpdateItem>>,
}

#[derive(Deserialize)]
struct TvdbUpdateItem {
    #[serde(rename = "recordId")]
    record_id: Option<i64>,
    #[serde(rename = "timeStamp")]
    timestamp: Option<i64>,
}

/// Polls TVDB `/v4/updates?type=series` once since the persisted watermark and marks any matching
/// `tvdb:/series/{id}/*` cache entries stale so the next client read triggers a background SWR refresh.
pub async fn sync_tvdb_updates_once(state: &AppState) -> Result<u64> {
    let Some(ref tvdb) = state.tvdb_upstream else {
        return Ok(0);
    };

    let now = unix_now();
    let default_since = now.saturating_sub(TVDB_UPDATES_LOOKBACK_SECS);
    let persisted = state
        .cache
        .get_meta(META_TVDB_UPDATES_SINCE)
        .await?
        .and_then(|s| s.parse::<i64>().ok());
    let since = persisted
        .unwrap_or(default_since)
        .clamp(now.saturating_sub(TVDB_UPDATES_MAX_REPLAY_SECS), now.saturating_sub(60));
    let bucketed_since = (since / 900) * 900;

    let Some(_permit) = state.limiters.acquire_tvdb_upstream().await else {
        debug!("Skipping TVDB updates sync tick: upstream concurrency busy");
        return Ok(0);
    };

    let req = CanonicalRequest {
        upstream_path: "/updates".to_string(),
        query_pairs: vec![
            ("page".to_string(), "0".to_string()),
            ("since".to_string(), bucketed_since.to_string()),
            ("type".to_string(), "series".to_string()),
        ],
        cache_key: format!("tvdb:/updates?page=0&since={bucketed_since}&type=series"),
        policy: CachePolicy::UPDATES_15M,
    };

    Metrics::inc(&state.metrics.tvdb.upstream_requests);
    let resp = match tvdb.fetch(&req).await {
        Ok(r) => r,
        Err(e) => {
            Metrics::inc(&state.metrics.tvdb.upstream_errors);
            return Err(e);
        }
    };

    if resp.status_code != 200 {
        return Ok(0);
    }

    let parsed: TvdbUpdatesResponse = serde_json::from_slice(&resp.body)?;
    let mut series_ids = BTreeSet::new();
    let mut max_ts = now.saturating_sub(60);

    if let Some(items) = parsed.data {
        for item in items {
            if let Some(ts) = item.timestamp
                && ts <= now
            {
                max_ts = max_ts.max(ts);
            }
            if let Some(id) = item.record_id
                && id > 0
                && series_ids.len() < MAX_INVALIDATIONS_PER_TICK
            {
                series_ids.insert(id);
            }
        }
    }

    let mut invalidated = 0u64;
    for series_id in &series_ids {
        // ASCII '/' (47) + 1 == '0' (48), so `[.../id/, .../id0)` is an exact PK prefix range scan.
        let prefix = format!("tvdb:/series/{series_id}/");
        let upper = format!("tvdb:/series/{series_id}0");
        invalidated += state.cache.mark_prefix_stale(&prefix, &upper).await?;
    }

    state
        .cache
        .set_meta(META_TVDB_UPDATES_SINCE, &max_ts.to_string())
        .await?;

    if invalidated > 0 {
        state
            .metrics
            .tvdb_updates_invalidated
            .fetch_add(invalidated, Ordering::Relaxed);
        info!(
            updated_series = series_ids.len(),
            invalidated_entries = invalidated,
            "Marked updated TVDB series cache entries stale from /v4/updates"
        );
    } else {
        debug!(
            updated_series = series_ids.len(),
            "TVDB /v4/updates sync completed with 0 cached entries affected"
        );
    }

    Ok(invalidated)
}
