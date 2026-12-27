use std::collections::{BTreeSet, HashSet};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use anyhow::Result;
use serde::Deserialize;
use tracing::{debug, info};

use crate::allowlist::{CachePolicy, CanonicalRequest, RouteFamily};
use crate::cache::unix_now;
use crate::metrics::Metrics;
use crate::routes::AppState;
use crate::upstream::{classify_upstream_error, should_trip_circuit};

const META_TMDB_CHANGES_DATE: &str = "tmdb_changes_last_date";
const META_TMDB_MOVIE_CURSOR: &str = "tmdb_changes_movie_cursor";
const META_TMDB_TV_CURSOR: &str = "tmdb_changes_tv_cursor";
const MAX_PAGES_PER_RESOURCE: u32 = 25;
const MAX_INVALIDATIONS_PER_RESOURCE: usize = 5000;
const MAX_SEEN_IDS_PER_DAY: usize = 50_000;

/// Tracks TMDB movie/TV IDs already invalidated across a rolling 2-day UTC window so
/// hourly `/changes` syncs and UTC midnight rollovers do not re-invalidate the same titles.
#[derive(Default)]
pub struct TmdbDailySeen {
    inner: Mutex<DailySeenState>,
}

#[derive(Default)]
struct DailySeenState {
    utc_date: String,
    movies: HashSet<i64>,
    tv: HashSet<i64>,
    prev_date: String,
    prev_movies: HashSet<i64>,
    prev_tv: HashSet<i64>,
}

impl DailySeenState {
    fn rotate_for_date(&mut self, utc_date: &str) {
        if self.utc_date == utc_date {
            return;
        }
        self.prev_date = std::mem::replace(&mut self.utc_date, utc_date.to_string());
        self.prev_movies = std::mem::take(&mut self.movies);
        self.prev_tv = std::mem::take(&mut self.tv);
    }
}

impl TmdbDailySeen {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn filter_unseen(
        &self,
        utc_date: &str,
        movies: &BTreeSet<i64>,
        tv: &BTreeSet<i64>,
    ) -> (Vec<i64>, Vec<i64>) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.rotate_for_date(utc_date);
        let unseen_movies = movies
            .iter()
            .copied()
            .filter(|id| !guard.movies.contains(id) && !guard.prev_movies.contains(id))
            .collect();
        let unseen_tv = tv
            .iter()
            .copied()
            .filter(|id| !guard.tv.contains(id) && !guard.prev_tv.contains(id))
            .collect();
        (unseen_movies, unseen_tv)
    }

    pub fn mark_seen(&self, utc_date: &str, movies: &[i64], tv: &[i64]) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.rotate_for_date(utc_date);
        for &id in movies {
            if guard.movies.len() >= MAX_SEEN_IDS_PER_DAY {
                break;
            }
            guard.movies.insert(id);
        }
        for &id in tv {
            if guard.tv.len() >= MAX_SEEN_IDS_PER_DAY {
                break;
            }
            guard.tv.insert(id);
        }
    }
}

#[derive(Deserialize)]
struct TmdbChangesResponse {
    results: Option<Vec<TmdbChangeItem>>,
    total_pages: Option<u32>,
}

#[derive(Deserialize)]
struct TmdbChangeItem {
    id: Option<i64>,
}

/// Polls TMDB `/3/movie/changes` and `/3/tv/changes` since the persisted UTC date watermark
/// and marks matching cached `/movie/{id}*` and `/tv/{id}*` entries stale in a single SQLite transaction.
pub async fn sync_tmdb_changes_once(state: &AppState) -> Result<u64> {
    let res = sync_tmdb_changes_once_inner(state).await;
    match &res {
        Ok(_) => state.metrics.tmdb.record_invalidator_ok(unix_now()),
        Err(_) => state.metrics.tmdb.record_invalidator_error(),
    }
    res
}

fn parse_cursor(raw: Option<String>, now_unix: i64) -> Option<(String, String, u32)> {
    let text = raw?;
    let mut parts = text.split('|');
    let start = parts.next()?.trim();
    let end = parts.next()?.trim();
    let page: u32 = parts.next()?.trim().parse().ok()?;
    if page == 0 || !is_recent_date(start, now_unix) || !is_recent_date(end, now_unix) {
        return None;
    }
    Some((start.to_string(), end.to_string(), page))
}

async fn sync_tmdb_changes_once_inner(state: &AppState) -> Result<u64> {
    let Some(ref tmdb) = state.tmdb_upstream else {
        return Ok(0);
    };

    if state.limiters.tmdb_circuit().is_blocked() {
        debug!("Skipping TMDB changes sync: circuit/cooldown active");
        return Ok(0);
    }

    let now = unix_now();
    let today = format_utc_date(now);
    let yesterday = format_utc_date(now.saturating_sub(86_400));
    let persisted = state.cache.get_meta(META_TMDB_CHANGES_DATE).await?;
    let default_start = persisted
        .filter(|d| is_recent_date(d, now))
        .unwrap_or(yesterday);

    let mut movie_ids = BTreeSet::new();
    let mut tv_ids = BTreeSet::new();
    let mut all_exhausted = true;

    for (endpoint, cursor_key, bucket) in [
        ("/movie/changes", META_TMDB_MOVIE_CURSOR, &mut movie_ids),
        ("/tv/changes", META_TMDB_TV_CURSOR, &mut tv_ids),
    ] {
        // Resume an unfinished window from its persisted page cursor so pages > 25 are reached
        // instead of stalling on the lowest numeric TMDB IDs forever.
        let (start_date, end_date, start_page) =
            parse_cursor(state.cache.get_meta(cursor_key).await?, now)
                .unwrap_or_else(|| (default_start.clone(), today.clone(), 1));

        let mut page = start_page;
        let mut pages_this_tick = 0u32;
        let mut resource_done = false;
        let mut next_cursor_page: Option<u32> = None;

        loop {
            if pages_this_tick >= MAX_PAGES_PER_RESOURCE {
                next_cursor_page = Some(page);
                break;
            }
            let Some(_permit) = state.limiters.acquire_tmdb_upstream_swr().await else {
                debug!(
                    endpoint,
                    page, "Pausing TMDB changes sync tick: upstream concurrency busy"
                );
                next_cursor_page = Some(page);
                break;
            };

            let Ok(circuit_permit) = state.limiters.tmdb_circuit().try_enter() else {
                debug!(
                    endpoint,
                    page, "Pausing TMDB changes sync tick: circuit/cooldown active"
                );
                next_cursor_page = Some(page);
                break;
            };

            if state.limiters.tmdb_quota().try_consume(unix_now()).is_err() {
                debug!(
                    endpoint,
                    page, "Pausing TMDB changes sync tick: daily TMDB quota exhausted"
                );
                next_cursor_page = Some(page);
                break;
            }

            let req = CanonicalRequest {
                upstream_path: endpoint.to_string(),
                query_pairs: vec![
                    ("end_date".to_string(), end_date.clone()),
                    ("page".to_string(), page.to_string()),
                    ("start_date".to_string(), start_date.clone()),
                ],
                cache_key: format!(
                    "{endpoint}?end_date={end_date}&page={page}&start_date={start_date}"
                ),
                policy: CachePolicy::DISCOVER_L1_2H,
                route_family: RouteFamily::Discover,
            };

            Metrics::inc(&state.metrics.tmdb.upstream_requests);
            let resp = match tmdb.fetch(&req).await {
                Ok(r) => {
                    circuit_permit.record_success();
                    r
                }
                Err(e) => {
                    let kind = classify_upstream_error(&e);
                    state.metrics.tmdb.record_upstream_error(kind);
                    if should_trip_circuit(kind) {
                        circuit_permit.record_failure();
                    } else {
                        circuit_permit.record_neutral();
                    }
                    let cursor_val = format!("{start_date}|{end_date}|{page}");
                    let _ = state.cache.set_meta(cursor_key, &cursor_val).await;
                    return Err(e);
                }
            };

            pages_this_tick += 1;
            if resp.status_code != 200 {
                next_cursor_page = Some(page);
                break;
            }

            let parsed: TmdbChangesResponse = serde_json::from_slice(&resp.body)?;
            let total_pages = parsed.total_pages.unwrap_or(1);
            let items = parsed.results.unwrap_or_default();

            let mut hit_cap = false;
            for item in &items {
                if let Some(id) = item.id
                    && id > 0
                {
                    if bucket.len() >= MAX_INVALIDATIONS_PER_RESOURCE && !bucket.contains(&id) {
                        hit_cap = true;
                        break;
                    }
                    bucket.insert(id);
                }
            }

            if page >= total_pages || items.is_empty() {
                resource_done = true;
                break;
            }
            if hit_cap {
                next_cursor_page = Some(page + 1);
                break;
            }
            page += 1;
        }

        if resource_done {
            state.cache.set_meta(cursor_key, "").await?;
        } else {
            all_exhausted = false;
            if let Some(np) = next_cursor_page {
                let cursor_val = format!("{start_date}|{end_date}|{np}");
                state.cache.set_meta(cursor_key, &cursor_val).await?;
            }
        }
    }

    // Deduplicate against IDs already invalidated earlier on the same UTC date so hourly syncs
    // do not re-invalidate freshly re-fetched titles every hour all day.
    let (new_movies, new_tv) = state
        .tmdb_daily_seen
        .filter_unseen(&today, &movie_ids, &tv_ids);
    let mut base_paths = Vec::with_capacity(new_movies.len() + new_tv.len());
    for id in &new_movies {
        base_paths.push(format!("/movie/{id}"));
    }
    for id in &new_tv {
        base_paths.push(format!("/tv/{id}"));
    }

    let invalidated = state.cache.mark_tmdb_resources_stale(&base_paths).await?;
    state
        .tmdb_daily_seen
        .mark_seen(&today, &new_movies, &new_tv);

    if all_exhausted {
        state.cache.set_meta(META_TMDB_CHANGES_DATE, &today).await?;
    }

    if invalidated > 0 {
        state
            .metrics
            .tmdb_changes_invalidated
            .fetch_add(invalidated, Ordering::Relaxed);
        info!(
            movies_changed = movie_ids.len(),
            tv_changed = tv_ids.len(),
            invalidated_entries = invalidated,
            "Marked changed TMDB movie/TV cache entries stale from /changes"
        );
    } else {
        debug!(
            movies_changed = movie_ids.len(),
            tv_changed = tv_ids.len(),
            "TMDB /changes sync completed with 0 cached entries affected"
        );
    }

    Ok(invalidated)
}

fn is_recent_date(date_str: &str, now_unix: i64) -> bool {
    let b = date_str.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Ok(year) = date_str[0..4].parse::<i64>() else {
        return false;
    };
    let Ok(month) = date_str[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = date_str[8..10].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    let days = days_from_civil(year, month, day);
    let ts = days * 86_400;
    // TMDB /changes API supports at most a 14-day window.
    now_unix.saturating_sub(ts) <= 13 * 86_400 && ts <= now_unix.saturating_add(86_400)
}

pub(crate) fn format_utc_date(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Howard Hinnant's days-to-civil algorithm (inverse of `days_from_civil`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_dates_accurately() {
        assert_eq!(format_utc_date(0), "1970-01-01");
        assert_eq!(format_utc_date(10_957 * 86_400), "2000-01-01");
        assert_eq!(
            format_utc_date(days_from_civil(2026, 12, 21) * 86_400 + 3600),
            "2026-12-21"
        );
    }
}
