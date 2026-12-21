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
use tracing::{debug, warn};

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

        if now >= stale_until {
            return None;
        }

        let entry = Arc::new(CachedEntry {
            status_code: status_code.clamp(100, 599) as u16,
            body_gzip: Bytes::from(body_vec),
            fetched_at,
            fresh_until,
            stale_until,
            last_hit_at: AtomicI64::new(last_hit_at),
        });

        let is_stale = !entry.is_fresh(now);
        self.l1.insert(key.to_string(), entry.clone()).await;
        self.maybe_touch_last_hit(key, &entry, now);

        Some(CacheHit {
            entry,
            tier: CacheTier::L2,
            is_stale,
        })
    }

    /// Lazily updates `last_hit_at` in SQLite at most once per hour per key (including hot L1 hits)
    /// so LRU eviction does not prematurely drop heavily accessed entries.
    fn maybe_touch_last_hit(&self, key: &str, entry: &CachedEntry, now: i64) {
        if !entry.try_claim_touch(now) {
            return;
        }
        let db = self.db.clone();
        let key_owned = key.to_string();
        tokio::spawn(async move {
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
        let store = CacheStore::open(&dir.path().join("cache.db"), 4 * 1024 * 1024, 16 * 1024 * 1024)
            .await
            .unwrap();

        let base_ts = 1_700_000_000i64;
        let entry = Arc::new(
            CachedEntry::from_plain_json(200, br#"{"ok":true}"#, base_ts, 86400, 86400).unwrap(),
        );
        store.put("/configuration".to_string(), entry).await;

        // Hit L1 more than 1 hour later -> should asynchronously touch last_hit_at in SQLite.
        let later_ts = base_ts + 4000;
        let hit = store.get("/configuration", later_ts).await.unwrap();
        assert_eq!(hit.tier, CacheTier::L1);
        assert_eq!(hit.entry.last_hit_at(), later_ts);

        tokio::time::sleep(Duration::from_millis(50)).await;
        let stored_ts: i64 = sqlx::query_scalar(
            "SELECT last_hit_at FROM cache_entries WHERE cache_key = '/configuration'",
        )
        .fetch_one(&store.db)
        .await
        .unwrap();
        assert_eq!(stored_ts, later_ts);
    }
}
