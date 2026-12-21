use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use moka::future::Cache as MokaCache;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use crate::allowlist::CACHE_SCHEMA_VERSION;

const LAST_HIT_TOUCH_INTERVAL_SECS: i64 = 3600;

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
    tasks: TaskTracker,
}

impl CacheStore {
    pub async fn open(
        db_path: &Path,
        l1_max_bytes: u64,
        l2_max_bytes: u64,
        tasks: TaskTracker,
    ) -> Result<Self> {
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
                let _ = sqlx::query("PRAGMA incremental_vacuum").execute(&db).await;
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
            tasks,
        })
    }

    pub async fn get(&self, key: &str, now: i64) -> Option<CacheHit> {
        // 1. Check L1 RAM cache
        if let Some(entry) = self.l1.get(key).await {
            if entry.is_fresh(now) {
                self.maybe_touch_last_hit(key, &entry, now);
                return Some(CacheHit {
                    entry,
                    tier: CacheTier::L1,
                    is_stale: false,
                });
            }
            if entry.is_usable_stale(now) {
                self.maybe_touch_last_hit(key, &entry, now);
                return Some(CacheHit {
                    entry,
                    tier: CacheTier::L1,
                    is_stale: true,
                });
            }
            // Past stale_until; evict from L1.
            self.l1.invalidate(key).await;
        }

        // 2. Check L2 SQLite cache
        let entry = self.fetch_l2_row(key).await?;
        if now >= entry.stale_until {
            return None;
        }

        let is_stale = !entry.is_fresh(now);
        self.l1.insert(key.to_string(), entry.clone()).await;
        self.maybe_touch_last_hit(key, &entry, now);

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

    /// Lazily updates `last_hit_at` in SQLite at most once per hour per key (including hot L1 hits)
    /// so LRU eviction does not prematurely drop heavily accessed entries.
    fn maybe_touch_last_hit(&self, key: &str, entry: &CachedEntry, now: i64) {
        if !entry.try_claim_touch(now) {
            return;
        }
        let db = self.db.clone();
        let key_owned = key.to_string();
        self.tasks.spawn(async move {
            let _ = sqlx::query(
                "UPDATE cache_entries SET last_hit_at = ?1 WHERE cache_key = ?2",
            )
            .bind(now)
            .bind(&key_owned)
            .execute(&db)
            .await;
        });
    }

    pub async fn put(&self, key: String, entry: Arc<CachedEntry>) {
        self.l1.insert(key.clone(), entry.clone()).await;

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

        // Reclaim all accumulated free pages once deletions finish.
        if stats.expired_deleted > 0 || stats.lru_deleted > 0 {
            let _ = sqlx::query("PRAGMA incremental_vacuum")
                .execute(&self.db)
                .await;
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
    async fn l1_hit_lazily_touches_sqlite_last_hit_at() {
        let dir = TempDir::new().unwrap();
        let tasks = TaskTracker::new();
        let store = CacheStore::open(
            &dir.path().join("cache.db"),
            4 * 1024 * 1024,
            16 * 1024 * 1024,
            tasks.clone(),
        )
        .await
        .unwrap();

        let base_ts = 1_700_000_000i64;
        let entry = Arc::new(
            CachedEntry::from_plain_json(200, br#"{"ok":true}"#, base_ts, 86400, 86400).unwrap(),
        );
        store.put("/configuration".to_string(), entry).await;

        let later_ts = base_ts + 4000;
        let hit = store.get("/configuration", later_ts).await.unwrap();
        assert_eq!(hit.tier, CacheTier::L1);
        assert_eq!(hit.entry.last_hit_at(), later_ts);

        tasks.close();
        tasks.wait().await;

        let stored_ts: i64 = sqlx::query_scalar(
            "SELECT last_hit_at FROM cache_entries WHERE cache_key = '/configuration'",
        )
        .fetch_one(&store.db)
        .await
        .unwrap();
        assert_eq!(stored_ts, later_ts);
    }

    #[tokio::test]
    async fn schema_version_mismatch_clears_old_entries() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("cache.db");
        let store = CacheStore::open(&db_path, 4 * 1024 * 1024, 16 * 1024 * 1024, TaskTracker::new())
            .await
            .unwrap();
        let entry = Arc::new(
            CachedEntry::from_plain_json(200, br#"{"ok":true}"#, unix_now(), 86400, 86400).unwrap(),
        );
        store.put("/configuration".to_string(), entry).await;
        assert_eq!(store.entry_count().await, 1);

        // Simulate older schema version on disk.
        sqlx::query("UPDATE cache_meta SET v = '1' WHERE k = 'schema_version'")
            .execute(&store.db)
            .await
            .unwrap();
        store.shutdown().await;

        let store2 = CacheStore::open(&db_path, 4 * 1024 * 1024, 16 * 1024 * 1024, TaskTracker::new())
            .await
            .unwrap();
        assert_eq!(store2.entry_count().await, 0);
        assert!(store2.health_check().await.is_ok());
    }
}
