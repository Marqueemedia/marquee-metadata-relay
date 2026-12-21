use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use moka::future::Cache as MokaCache;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use tracing::{debug, info, warn};

use crate::allowlist::CACHE_SCHEMA_VERSION;

const LAST_HIT_TOUCH_INTERVAL_SECS: i64 = 3600;
const MAX_PENDING_TOUCHES: usize = 10_000;
/// Cap per-prune incremental vacuum to 2,000 pages (~8 MiB at 4 KiB pages) so large DBs never stall writers.
const INCREMENTAL_VACUUM_PAGES: u32 = 2000;

#[derive(Debug)]
pub struct CachedEntry {
    pub status_code: u16,
    pub body_gzip: Bytes,
    pub fetched_at: i64,
    pub fresh_until: i64,
    pub stale_until: i64,
    last_hit_at: AtomicI64,
}

impl CachedEntry {
    pub fn from_plain_json(
        status_code: u16,
        plain_body: &[u8],
        now: i64,
        fresh_ttl_secs: u64,
        swr_ttl_secs: u64,
    ) -> Result<Self> {
        let mut encoder =
            GzEncoder::new(Vec::with_capacity(plain_body.len() / 3), Compression::fast());
        encoder.write_all(plain_body)?;
        let compressed = encoder.finish()?;
        let fresh_until = now.saturating_add(fresh_ttl_secs as i64);
        let stale_until = fresh_until.saturating_add(swr_ttl_secs as i64);
        Ok(Self {
            status_code,
            body_gzip: Bytes::from(compressed),
            fetched_at: now,
            fresh_until,
            stale_until,
            last_hit_at: AtomicI64::new(now),
        })
    }

    pub fn last_hit_at(&self) -> i64 {
        self.last_hit_at.load(Ordering::Relaxed)
    }

    pub fn fresh_ttl_secs(&self) -> u64 {
        self.fresh_until.saturating_sub(self.fetched_at).max(0) as u64
    }

    /// Weak ETag derived from fetch timestamp and compressed payload length.
    pub fn etag(&self) -> String {
        format!("W/\"{}-{}\"", self.fetched_at, self.body_gzip.len())
    }

    /// Atomically claims a lazy `last_hit_at` touch if at least `LAST_HIT_TOUCH_INTERVAL_SECS`
    /// have elapsed since the previous touch.
    fn try_claim_touch(&self, now: i64) -> bool {
        let prev = self.last_hit_at.load(Ordering::Relaxed);
        if now - prev < LAST_HIT_TOUCH_INTERVAL_SECS {
            return false;
        }
        self.last_hit_at
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    pub fn decompress_body(&self) -> Result<Bytes> {
        let mut decoder = GzDecoder::new(&self.body_gzip[..]);
        let mut out = Vec::with_capacity(self.body_gzip.len() * 3);
        decoder.read_to_end(&mut out)?;
        Ok(Bytes::from(out))
    }

    pub fn is_fresh(&self, now: i64) -> bool {
        now < self.fresh_until
    }

    pub fn is_usable_stale(&self, now: i64) -> bool {
        now >= self.fresh_until && now < self.stale_until
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheTier {
    L1,
    L2,
}

#[derive(Debug, Clone)]
pub struct CacheHit {
    pub entry: Arc<CachedEntry>,
    pub tier: CacheTier,
    pub is_stale: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PruneStats {
    pub expired_deleted: u64,
    pub lru_deleted: u64,
    pub db_size_bytes: u64,
}

#[derive(Clone)]
pub struct CacheStore {
    l1: MokaCache<String, Arc<CachedEntry>>,
    db: SqlitePool,
    l2_max_bytes: u64,
    pending_touches: Arc<Mutex<HashMap<String, i64>>>,
}

impl CacheStore {
    pub async fn open(db_path: &Path, l1_max_bytes: u64, l2_max_bytes: u64) -> Result<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("Failed to create cache directory {}", parent.display()))?;
        }

        let opts = SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .pragma("temp_store", "MEMORY")
            .pragma("auto_vacuum", "INCREMENTAL");

        let db = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .context("Failed to open SQLite L2 cache")?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS cache_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            ) WITHOUT ROWID
            "#,
        )
        .execute(&db)
        .await
        .context("Failed to initialize cache_meta table")?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS cache_entries (
                cache_key    TEXT PRIMARY KEY,
                status_code  INTEGER NOT NULL,
                body_gzip    BLOB NOT NULL,
                fetched_at   INTEGER NOT NULL,
                fresh_until  INTEGER NOT NULL,
                stale_until  INTEGER NOT NULL,
                last_hit_at  INTEGER NOT NULL
            ) WITHOUT ROWID
            "#,
        )
        .execute(&db)
        .await
        .context("Failed to initialize cache_entries table")?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_cache_stale_until ON cache_entries(stale_until)",
        )
        .execute(&db)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_cache_last_hit_at ON cache_entries(last_hit_at)",
        )
        .execute(&db)
        .await?;

        let expected_ver = CACHE_SCHEMA_VERSION.to_string();
        let current_ver: Option<String> =
            sqlx::query_scalar("SELECT v FROM cache_meta WHERE k = 'schema_version'")
                .fetch_optional(&db)
                .await?;
        if current_ver.as_deref() != Some(expected_ver.as_str()) {
            let cleared = sqlx::query("DELETE FROM cache_entries")
                .execute(&db)
                .await?
                .rows_affected();
            sqlx::query(
                r#"
                INSERT INTO cache_meta (k, v) VALUES ('schema_version', ?1)
                ON CONFLICT(k) DO UPDATE SET v = excluded.v
                "#,
            )
            .bind(&expected_ver)
            .execute(&db)
            .await?;
            if cleared > 0 {
                let _ = sqlx::query("PRAGMA incremental_vacuum(2000)")
                    .execute(&db)
                    .await;
                info!(
                    previous_version = current_ver.as_deref().unwrap_or("none"),
                    new_version = CACHE_SCHEMA_VERSION,
                    cleared_entries = cleared,
                    "Cleared L2 cache entries after schema version bump"
                );
            }
        }

        let l1 = MokaCache::builder()
            .max_capacity(l1_max_bytes.max(1024 * 1024))
            .weigher(|k: &String, v: &Arc<CachedEntry>| -> u32 {
                (k.len() + v.body_gzip.len() + 128).min(u32::MAX as usize) as u32
            })
            .build();

        Ok(Self {
            l1,
            db,
            l2_max_bytes,
            pending_touches: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub async fn get(&self, key: &str, now: i64, check_l2: bool) -> Option<CacheHit> {
        // 1. Check L1 RAM cache
        if let Some(entry) = self.l1.get(key).await {
            if entry.is_fresh(now) {
                if check_l2 {
                    self.record_touch(key, &entry, now);
                }
                return Some(CacheHit {
                    entry,
                    tier: CacheTier::L1,
                    is_stale: false,
                });
            }
            if entry.is_usable_stale(now) {
                if check_l2 {
                    self.record_touch(key, &entry, now);
                }
                return Some(CacheHit {
                    entry,
                    tier: CacheTier::L1,
                    is_stale: true,
                });
            }
            // Past stale_until; evict from L1.
            self.l1.invalidate(key).await;
        }

        if !check_l2 {
            return None;
        }

        // 2. Check L2 SQLite cache
        let entry = self.fetch_l2_row(key).await?;
        if now >= entry.stale_until {
            return None;
        }

        let is_stale = !entry.is_fresh(now);
        self.l1.insert(key.to_string(), entry.clone()).await;
        self.record_touch(key, &entry, now);

        Some(CacheHit {
            entry,
            tier: CacheTier::L2,
            is_stale,
        })
    }

    /// Returns an expired `200 OK` entry still present in SQLite as a `STALE-IF-ERROR` fallback
    /// when upstream is unreachable or failing. Never returns expired `404` rows.
    pub async fn get_stale_fallback(&self, key: &str) -> Option<Arc<CachedEntry>> {
        let entry = self.fetch_l2_row(key).await?;
        if entry.status_code == 200 {
            Some(entry)
        } else {
            None
        }
    }

    async fn fetch_l2_row(&self, key: &str) -> Option<Arc<CachedEntry>> {
        let row = sqlx::query(
            r#"
            SELECT status_code, body_gzip, fetched_at, fresh_until, stale_until, last_hit_at
            FROM cache_entries
            WHERE cache_key = ?1
            "#,
        )
        .bind(key)
        .fetch_optional(&self.db)
        .await;

        let row = match row {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                warn!(error = %e, "SQLite L2 cache read failed");
                return None;
            }
        };

        let status_code: i64 = row.get("status_code");
        let body_vec: Vec<u8> = row.get("body_gzip");
        let fetched_at: i64 = row.get("fetched_at");
        let fresh_until: i64 = row.get("fresh_until");
        let stale_until: i64 = row.get("stale_until");
        let last_hit_at: i64 = row.get("last_hit_at");

        Some(Arc::new(CachedEntry {
            status_code: status_code.clamp(100, 599) as u16,
            body_gzip: Bytes::from(body_vec),
            fetched_at,
            fresh_until,
            stale_until,
            last_hit_at: AtomicI64::new(last_hit_at),
        }))
    }

    /// Records a dirty `last_hit_at` timestamp in memory (at most once per hour per key)
    /// to be flushed in a single batched SQLite transaction.
    fn record_touch(&self, key: &str, entry: &CachedEntry, now: i64) {
        if !entry.try_claim_touch(now) {
            return;
        }
        let mut map = self
            .pending_touches
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if map.len() < MAX_PENDING_TOUCHES || map.contains_key(key) {
            map.insert(key.to_string(), now);
        }
    }

    /// Flushes all buffered `last_hit_at` updates to SQLite in a single transaction.
    pub async fn flush_pending_touches(&self) -> u64 {
        let batch = {
            let mut map = self
                .pending_touches
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if map.is_empty() {
                return 0;
            }
            std::mem::take(&mut *map)
        };

        let count = batch.len() as u64;
        let Ok(mut tx) = self.db.begin().await else {
            warn!("Failed to start SQLite transaction for batched last_hit_at flush");
            return 0;
        };

        for (key, ts) in batch {
            if let Err(e) = sqlx::query(
                "UPDATE cache_entries SET last_hit_at = ?1 WHERE cache_key = ?2",
            )
            .bind(ts)
            .bind(&key)
            .execute(&mut *tx)
            .await
            {
                warn!(error = %e, cache_key = %key, "Failed updating batched last_hit_at");
                let _ = tx.rollback().await;
                return 0;
            }
        }

        if let Err(e) = tx.commit().await {
            warn!(error = %e, "Failed committing batched last_hit_at transaction");
            return 0;
        }

        debug!(flushed = count, "Flushed batched L2 last_hit_at touches");
        count
    }

    pub async fn put(&self, key: String, entry: Arc<CachedEntry>, persist_l2: bool) {
        self.l1.insert(key.clone(), entry.clone()).await;

        if !persist_l2 {
            return;
        }

        let res = sqlx::query(
            r#"
            INSERT INTO cache_entries
                (cache_key, status_code, body_gzip, fetched_at, fresh_until, stale_until, last_hit_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(cache_key) DO UPDATE SET
                status_code = excluded.status_code,
                body_gzip   = excluded.body_gzip,
                fetched_at  = excluded.fetched_at,
                fresh_until = excluded.fresh_until,
                stale_until = excluded.stale_until,
                last_hit_at = excluded.last_hit_at
            "#,
        )
        .bind(&key)
        .bind(entry.status_code as i64)
        .bind(entry.body_gzip.as_ref())
        .bind(entry.fetched_at)
        .bind(entry.fresh_until)
        .bind(entry.stale_until)
        .bind(entry.last_hit_at())
        .execute(&self.db)
        .await;

        if let Err(e) = res {
            warn!(error = %e, cache_key = %key, "SQLite L2 cache write failed");
        }
    }

    /// Marks all cached keys in `[prefix, upper_bound)` stale (`fresh_until = 0`) in SQLite and
    /// evicts them from L1 so the next request serves `STALE` immediately and refreshes in the background.
    pub async fn mark_prefix_stale(&self, prefix: &str, upper_bound: &str) -> Result<u64> {
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT cache_key FROM cache_entries WHERE cache_key >= ?1 AND cache_key < ?2 AND fresh_until > 0",
        )
        .bind(prefix)
        .bind(upper_bound)
        .fetch_all(&self.db)
        .await?;

        if keys.is_empty() {
            return Ok(0);
        }

        sqlx::query(
            "UPDATE cache_entries SET fresh_until = 0 WHERE cache_key >= ?1 AND cache_key < ?2 AND fresh_until > 0",
        )
        .bind(prefix)
        .bind(upper_bound)
        .execute(&self.db)
        .await?;

        for k in &keys {
            self.l1.invalidate(k).await;
        }
        Ok(keys.len() as u64)
    }

    pub async fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let val = sqlx::query_scalar("SELECT v FROM cache_meta WHERE k = ?1")
            .bind(key)
            .fetch_optional(&self.db)
            .await?;
        Ok(val)
    }

    pub async fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO cache_meta (k, v) VALUES (?1, ?2)
            ON CONFLICT(k) DO UPDATE SET v = excluded.v
            "#,
        )
        .bind(key)
        .bind(value)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    pub async fn prune(&self, now: i64) -> Result<PruneStats> {
        let mut stats = PruneStats::default();

        let expired = sqlx::query("DELETE FROM cache_entries WHERE stale_until < ?1")
            .bind(now)
            .execute(&self.db)
            .await?;
        stats.expired_deleted = expired.rows_affected();

        // Check live (non-freelist) bytes before evicting so un-vacuumed free pages
        // never trigger unnecessary over-eviction.
        let mut live_bytes = self.live_db_bytes().await?;
        let target_bytes = (self.l2_max_bytes as f64 * 0.85) as u64;

        if live_bytes > self.l2_max_bytes {
            // Evict least-recently-used rows in batches of 500.
            for _ in 0..50 {
                let deleted = sqlx::query(
                    r#"
                    DELETE FROM cache_entries
                    WHERE cache_key IN (
                        SELECT cache_key FROM cache_entries
                        ORDER BY last_hit_at ASC
                        LIMIT 500
                    )
                    "#,
                )
                .execute(&self.db)
                .await?;
                let n = deleted.rows_affected();
                stats.lru_deleted += n;
                if n == 0 {
                    break;
                }
                live_bytes = self.live_db_bytes().await?;
                if live_bytes <= target_bytes {
                    break;
                }
            }
        }

        // Reclaim free pages in bounded chunks (~8 MiB/pass) so large DBs never stall writers.
        if stats.expired_deleted > 0 || stats.lru_deleted > 0 {
            let pragma = format!("PRAGMA incremental_vacuum({INCREMENTAL_VACUUM_PAGES})");
            let _ = sqlx::query(&pragma).execute(&self.db).await;
        }

        let db_bytes = self.db_size_bytes().await?;
        stats.db_size_bytes = db_bytes;
        debug!(
            expired_deleted = stats.expired_deleted,
            lru_deleted = stats.lru_deleted,
            db_size_bytes = stats.db_size_bytes,
            "Completed L2 cache prune"
        );
        Ok(stats)
    }

    pub async fn health_check(&self) -> Result<()> {
        let _: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.db)
            .await
            .context("SQLite health check failed")?;
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.flush_pending_touches().await;
        if let Err(e) = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&self.db)
            .await
        {
            warn!(error = %e, "SQLite WAL checkpoint on shutdown failed");
        }
        self.db.close().await;
    }

    async fn live_db_bytes(&self) -> Result<u64> {
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&self.db)
            .await?;
        let freelist_count: i64 = sqlx::query_scalar("PRAGMA freelist_count")
            .fetch_one(&self.db)
            .await?;
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&self.db)
            .await?;
        let used_pages = page_count.saturating_sub(freelist_count).max(0) as u64;
        Ok(used_pages.saturating_mul(page_size.max(0) as u64))
    }

    pub async fn db_size_bytes(&self) -> Result<u64> {
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&self.db)
            .await?;
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&self.db)
            .await?;
        Ok((page_count.max(0) as u64).saturating_mul(page_size.max(0) as u64))
    }

    pub async fn entry_count(&self) -> u64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM cache_entries")
            .fetch_one(&self.db)
            .await
            .unwrap_or(0)
            .max(0) as u64
    }

    pub fn l1_weighted_size(&self) -> u64 {
        self.l1.weighted_size()
    }

    pub fn l1_entry_count(&self) -> u64 {
        self.l1.entry_count()
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn l1_hit_batches_and_flushes_sqlite_last_hit_at() {
        let dir = TempDir::new().unwrap();
        let store = CacheStore::open(
            &dir.path().join("cache.db"),
            4 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .await
        .unwrap();

        let base_ts = 1_700_000_000i64;
        let entry = Arc::new(
            CachedEntry::from_plain_json(200, br#"{"ok":true}"#, base_ts, 86400, 86400).unwrap(),
        );
        store.put("/configuration".to_string(), entry, true).await;

        let later_ts = base_ts + 4000;
        let hit = store.get("/configuration", later_ts, true).await.unwrap();
        assert_eq!(hit.tier, CacheTier::L1);
        assert_eq!(hit.entry.last_hit_at(), later_ts);

        // Flush batched touches in one transaction.
        assert_eq!(store.flush_pending_touches().await, 1);

        let stored_ts: i64 = sqlx::query_scalar(
            "SELECT last_hit_at FROM cache_entries WHERE cache_key = '/configuration'",
        )
        .fetch_one(&store.db)
        .await
        .unwrap();
        assert_eq!(stored_ts, later_ts);
    }

    #[tokio::test]
    async fn l1_only_entries_never_write_to_sqlite() {
        let dir = TempDir::new().unwrap();
        let store = CacheStore::open(
            &dir.path().join("cache.db"),
            4 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .await
        .unwrap();

        let now = unix_now();
        let entry = Arc::new(
            CachedEntry::from_plain_json(200, br#"{"results":[]}"#, now, 7200, 86400).unwrap(),
        );
        store
            .put("/search/movie?query=dune".to_string(), entry, false)
            .await;

        assert_eq!(store.entry_count().await, 0);
        let hit = store
            .get("/search/movie?query=dune", now + 10, false)
            .await
            .unwrap();
        assert_eq!(hit.tier, CacheTier::L1);
    }

    #[tokio::test]
    async fn mark_prefix_stale_marks_matching_series_stale_without_affecting_others() {
        let dir = TempDir::new().unwrap();
        let store = CacheStore::open(
            &dir.path().join("cache.db"),
            4 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .await
        .unwrap();

        let now = unix_now();
        let e = || {
            Arc::new(
                CachedEntry::from_plain_json(200, br#"{"data":{}}"#, now, 86400, 86400).unwrap(),
            )
        };
        store
            .put("tvdb:/series/81189/extended".to_string(), e(), true)
            .await;
        store
            .put("tvdb:/series/81189/episodes/default?page=0".to_string(), e(), true)
            .await;
        store
            .put("tvdb:/series/811890/extended".to_string(), e(), true)
            .await;

        let n = store
            .mark_prefix_stale("tvdb:/series/81189/", "tvdb:/series/811890")
            .await
            .unwrap();
        assert_eq!(n, 2);

        // Matched entries are now served as STALE (ready for background SWR).
        let h1 = store
            .get("tvdb:/series/81189/extended", now + 1, true)
            .await
            .unwrap();
        assert!(h1.is_stale);

        // Unrelated series starting with 811890 remains FRESH.
        let h2 = store
            .get("tvdb:/series/811890/extended", now + 1, true)
            .await
            .unwrap();
        assert!(!h2.is_stale);
    }

    #[tokio::test]
    async fn schema_version_mismatch_clears_old_entries() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("cache.db");
        let store = CacheStore::open(&db_path, 4 * 1024 * 1024, 16 * 1024 * 1024)
            .await
            .unwrap();
        let entry = Arc::new(
            CachedEntry::from_plain_json(200, br#"{"ok":true}"#, unix_now(), 86400, 86400).unwrap(),
        );
        store.put("/configuration".to_string(), entry, true).await;
        assert_eq!(store.entry_count().await, 1);

        sqlx::query("UPDATE cache_meta SET v = '1' WHERE k = 'schema_version'")
            .execute(&store.db)
            .await
            .unwrap();
        store.shutdown().await;

        let store2 = CacheStore::open(&db_path, 4 * 1024 * 1024, 16 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(store2.entry_count().await, 0);
        assert!(store2.health_check().await.is_ok());
    }
}
