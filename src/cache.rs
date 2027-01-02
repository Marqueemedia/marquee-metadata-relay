use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use moka::future::Cache as MokaCache;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::allowlist::CACHE_SCHEMA_VERSION;
use crate::config::DEFAULT_MAX_UPSTREAM_BYTES;

const LAST_HIT_TOUCH_INTERVAL_SECS: i64 = 3600;
const MAX_PENDING_TOUCHES: usize = 10_000;
const TOUCH_FLUSH_CHUNK_SIZE: usize = 500;
const INVALIDATE_CHUNK_SIZE: usize = 200;
const EXPIRED_DELETE_BATCH_SIZE: i64 = 1000;
const EXPIRED_DELETE_MAX_BATCHES: usize = 50;
/// Cap per-prune incremental vacuum to 2,000 pages (~8 MiB at 4 KiB pages) so large DBs never stall writers.
const INCREMENTAL_VACUUM_PAGES: u32 = 2000;
const FREELIST_VACUUM_THRESHOLD_PAGES: i64 = 500;
const SQLITE_MMAP_SIZE_BYTES: &str = "268435456";
const SQLITE_JOURNAL_SIZE_LIMIT_BYTES: &str = "67108864";
const SQLITE_PAGE_SIZE_BYTES: &str = "8192";
const WRITE_QUEUE_CAPACITY: usize = 2048;
const WRITE_BATCH_MAX: usize = 64;
const OPTIMIZE_INTERVAL_SECS: i64 = 86_400;
const COMPRESS_OFFLOAD_THRESHOLD_BYTES: usize = 32 * 1024;
const DECOMPRESS_OFFLOAD_THRESHOLD_BYTES: usize = 16 * 1024;
const STATS_CACHE_TTL_SECS: i64 = 30;
const HEALTH_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_DECOMPRESSED_BYTES: usize = DEFAULT_MAX_UPSTREAM_BYTES;

#[derive(Debug)]
pub struct CachedEntry {
    pub status_code: u16,
    pub body_gzip: Bytes,
    pub etag: String,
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
        let etag = compute_content_etag(plain_body);
        let mut encoder = GzEncoder::new(
            Vec::with_capacity(plain_body.len() / 3),
            Compression::fast(),
        );
        encoder.write_all(plain_body)?;
        let compressed = encoder.finish()?;
        let fresh_until = now.saturating_add(fresh_ttl_secs as i64);
        let stale_until = fresh_until.saturating_add(swr_ttl_secs as i64);
        Ok(Self {
            status_code,
            body_gzip: Bytes::from(compressed),
            etag,
            fetched_at: now,
            fresh_until,
            stale_until,
            last_hit_at: AtomicI64::new(now),
        })
    }

    /// Compresses and hashes `plain_body`, offloading large payloads onto Tokio's blocking pool
    /// so async worker threads are never stalled by multi-megabyte JSON bodies.
    pub async fn from_plain_json_async(
        status_code: u16,
        plain_body: Bytes,
        now: i64,
        fresh_ttl_secs: u64,
        swr_ttl_secs: u64,
    ) -> Result<Self> {
        if plain_body.len() < COMPRESS_OFFLOAD_THRESHOLD_BYTES {
            return Self::from_plain_json(
                status_code,
                &plain_body,
                now,
                fresh_ttl_secs,
                swr_ttl_secs,
            );
        }
        tokio::task::spawn_blocking(move || {
            Self::from_plain_json(status_code, &plain_body, now, fresh_ttl_secs, swr_ttl_secs)
        })
        .await
        .context("Gzip compression task panicked")?
    }

    pub fn last_hit_at(&self) -> i64 {
        self.last_hit_at.load(Ordering::Relaxed)
    }

    pub fn fresh_ttl_secs(&self) -> u64 {
        self.fresh_until.saturating_sub(self.fetched_at).max(0) as u64
    }

    pub fn remaining_fresh_secs(&self, now: i64) -> u64 {
        self.fresh_until.saturating_sub(now).max(0) as u64
    }

    /// Stable content-derived weak ETag (`W/"<sha256_64bit_hex>-<plain_len>"`).
    pub fn etag(&self) -> &str {
        &self.etag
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
        decompress_gzip_bounded(&self.body_gzip, MAX_DECOMPRESSED_BYTES)
    }

    /// Decompresses cached gzip bytes, offloading larger payloads onto Tokio's blocking pool.
    pub async fn decompress_body_async(entry: &Arc<Self>) -> Result<Bytes> {
        if entry.body_gzip.len() < DECOMPRESS_OFFLOAD_THRESHOLD_BYTES {
            return entry.decompress_body();
        }
        let compressed = entry.body_gzip.clone();
        tokio::task::spawn_blocking(move || {
            decompress_gzip_bounded(&compressed, MAX_DECOMPRESSED_BYTES)
        })
        .await
        .context("Gzip decompression task panicked")?
    }

    pub fn is_fresh(&self, now: i64) -> bool {
        now < self.fresh_until
    }

    pub fn is_usable_stale(&self, now: i64) -> bool {
        now >= self.fresh_until && now < self.stale_until
    }
}

fn compute_content_etag(plain_body: &[u8]) -> String {
    let digest = Sha256::digest(plain_body);
    let prefix = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    format!("W/\"{prefix:016x}-{}\"", plain_body.len())
}

fn decompress_gzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Bytes> {
    let decoder = GzDecoder::new(compressed);
    let mut limited = decoder.take((max_bytes + 1) as u64);
    let mut out = Vec::with_capacity((compressed.len().saturating_mul(3)).min(max_bytes));
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        bail!("Decompressed cached payload exceeded maximum size of {max_bytes} bytes");
    }
    Ok(Bytes::from(out))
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
    pub freelist_bytes: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct L2Stats {
    pub entries: u64,
    pub db_size_bytes: u64,
    pub freelist_bytes: u64,
}

#[derive(Default)]
struct CachedL2Stats {
    entries: AtomicU64,
    db_size_bytes: AtomicU64,
    freelist_bytes: AtomicU64,
    refreshed_at: AtomicI64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CacheIoStatsSnapshot {
    pub evicted_expired: u64,
    pub evicted_lru: u64,
    pub prune_ok: u64,
    pub prune_errors: u64,
    pub last_prune_ts: i64,
    pub read_errors: u64,
    pub write_errors: u64,
    pub touch_flush_errors: u64,
    pub touches_flushed: u64,
}

#[derive(Default)]
struct CacheIoStats {
    evicted_expired: AtomicU64,
    evicted_lru: AtomicU64,
    prune_ok: AtomicU64,
    prune_errors: AtomicU64,
    last_prune_ts: AtomicI64,
    read_errors: AtomicU64,
    write_errors: AtomicU64,
    touch_flush_errors: AtomicU64,
    touches_flushed: AtomicU64,
}

enum WriteOp {
    Put {
        key: String,
        entry: Arc<CachedEntry>,
    },
    Flush(oneshot::Sender<()>),
}

async fn run_l2_write_worker(
    write_db: SqlitePool,
    io_stats: Arc<CacheIoStats>,
    mut rx: mpsc::Receiver<WriteOp>,
) {
    while let Some(first) = rx.recv().await {
        let mut puts: HashMap<String, Arc<CachedEntry>> = HashMap::new();
        let mut flushers: Vec<oneshot::Sender<()>> = Vec::new();
        let mut drained = 1usize;

        match first {
            WriteOp::Put { key, entry } => {
                puts.insert(key, entry);
            }
            WriteOp::Flush(tx) => flushers.push(tx),
        }

        while drained < WRITE_BATCH_MAX {
            match rx.try_recv() {
                Ok(WriteOp::Put { key, entry }) => {
                    puts.insert(key, entry);
                    drained += 1;
                }
                Ok(WriteOp::Flush(tx)) => {
                    flushers.push(tx);
                    drained += 1;
                }
                Err(_) => break,
            }
        }

        if !puts.is_empty() {
            let batch_len = puts.len() as u64;
            match write_db.begin().await {
                Ok(mut tx) => {
                    let mut failed = false;
                    for (key, entry) in &puts {
                        let res = sqlx::query(
                            r#"
                            INSERT INTO cache_entries
                                (cache_key, status_code, body_gzip, content_etag, fetched_at, fresh_until, stale_until, last_hit_at)
                            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                            ON CONFLICT(cache_key) DO UPDATE SET
                                status_code  = excluded.status_code,
                                body_gzip    = excluded.body_gzip,
                                content_etag = excluded.content_etag,
                                fetched_at   = excluded.fetched_at,
                                fresh_until  = excluded.fresh_until,
                                stale_until  = excluded.stale_until,
                                last_hit_at  = excluded.last_hit_at
                            "#,
                        )
                        .bind(key)
                        .bind(entry.status_code as i64)
                        .bind(entry.body_gzip.as_ref())
                        .bind(&entry.etag)
                        .bind(entry.fetched_at)
                        .bind(entry.fresh_until)
                        .bind(entry.stale_until)
                        .bind(entry.last_hit_at())
                        .execute(&mut *tx)
                        .await;

                        if let Err(e) = res {
                            warn!(error = %e, cache_key = %key, "SQLite L2 batched cache write failed");
                            failed = true;
                            break;
                        }
                    }

                    if failed {
                        let _ = tx.rollback().await;
                        io_stats
                            .write_errors
                            .fetch_add(batch_len, Ordering::Relaxed);
                    } else if let Err(e) = tx.commit().await {
                        io_stats
                            .write_errors
                            .fetch_add(batch_len, Ordering::Relaxed);
                        warn!(error = %e, batch_len, "SQLite L2 batched cache write commit failed");
                    }
                }
                Err(e) => {
                    io_stats
                        .write_errors
                        .fetch_add(batch_len, Ordering::Relaxed);
                    warn!(error = %e, batch_len, "Failed to start SQLite transaction for batched L2 writes");
                }
            }
        }

        for flusher in flushers {
            let _ = flusher.send(());
        }
    }
}

#[derive(Clone)]
pub struct CacheStore {
    l1: MokaCache<String, Arc<CachedEntry>>,
    /// Dedicated single-connection write pool serializes SQLite WAL writers without `SQLITE_BUSY` contention.
    write_db: SqlitePool,
    /// Multi-connection read-only pool serves concurrent L2 cache lookups without blocking on writers.
    read_db: SqlitePool,
    write_tx: mpsc::Sender<WriteOp>,
    l2_max_bytes: u64,
    pending_touches: Arc<Mutex<HashMap<String, i64>>>,
    l2_stats: Arc<CachedL2Stats>,
    last_optimize_ts: Arc<AtomicI64>,
    health_cache: Arc<Mutex<Option<(Instant, bool)>>>,
    io_stats: Arc<CacheIoStats>,
}

impl CacheStore {
    pub async fn open(db_path: &Path, l1_max_bytes: u64, l2_max_bytes: u64) -> Result<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await.with_context(|| {
                format!("Failed to create cache directory {}", parent.display())
            })?;
        }

        let write_opts = SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true)
            .pragma("page_size", SQLITE_PAGE_SIZE_BYTES)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .pragma("temp_store", "MEMORY")
            .pragma("cache_size", "-16384")
            .pragma("mmap_size", SQLITE_MMAP_SIZE_BYTES)
            .pragma("journal_size_limit", SQLITE_JOURNAL_SIZE_LIMIT_BYTES)
            .pragma("auto_vacuum", "INCREMENTAL");

        let write_db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(write_opts)
            .await
            .context("Failed to open SQLite L2 write pool")?;

        // Existing databases created before `auto_vacuum = INCREMENTAL` ignore incremental_vacuum
        // until switched to mode 2 and rebuilt once with VACUUM.
        let current_auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&write_db)
            .await
            .unwrap_or(0);
        if current_auto_vacuum != 2 {
            info!(
                previous_auto_vacuum = current_auto_vacuum,
                "Migrating SQLite L2 database to auto_vacuum=INCREMENTAL with one-time VACUUM"
            );
            sqlx::query("PRAGMA auto_vacuum = INCREMENTAL")
                .execute(&write_db)
                .await
                .context("Failed setting PRAGMA auto_vacuum=INCREMENTAL")?;
            sqlx::query("VACUUM")
                .execute(&write_db)
                .await
                .context("Failed running one-time VACUUM for incremental auto_vacuum")?;
        }

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS cache_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            ) WITHOUT ROWID
            "#,
        )
        .execute(&write_db)
        .await
        .context("Failed to initialize cache_meta table")?;

        let expected_ver = CACHE_SCHEMA_VERSION.to_string();
        let current_ver: Option<String> =
            sqlx::query_scalar("SELECT v FROM cache_meta WHERE k = 'schema_version'")
                .fetch_optional(&write_db)
                .await?;
        let schema_changed = current_ver.as_deref() != Some(expected_ver.as_str());

        if schema_changed {
            // Drop and recreate cache_entries cleanly when schema version changes
            // (e.g., migrating off WITHOUT ROWID + adding content_etag).
            let _ = sqlx::query("DROP TABLE IF EXISTS cache_entries")
                .execute(&write_db)
                .await;
        }

        // Regular rowid table (NOT WITHOUT ROWID): avoids storing large compressed BLOBs
        // inside the primary B-tree and keeps secondary indexes compact (8-byte rowid pointers).
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS cache_entries (
                cache_key    TEXT PRIMARY KEY,
                status_code  INTEGER NOT NULL,
                body_gzip    BLOB NOT NULL,
                content_etag TEXT NOT NULL,
                fetched_at   INTEGER NOT NULL,
                fresh_until  INTEGER NOT NULL,
                stale_until  INTEGER NOT NULL,
                last_hit_at  INTEGER NOT NULL
            )
            "#,
        )
        .execute(&write_db)
        .await
        .context("Failed to initialize cache_entries table")?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_cache_stale_until ON cache_entries(stale_until)",
        )
        .execute(&write_db)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_cache_last_hit_at ON cache_entries(last_hit_at)",
        )
        .execute(&write_db)
        .await?;

        if schema_changed {
            sqlx::query(
                r#"
                INSERT INTO cache_meta (k, v) VALUES ('schema_version', ?1)
                ON CONFLICT(k) DO UPDATE SET v = excluded.v
                "#,
            )
            .bind(&expected_ver)
            .execute(&write_db)
            .await?;
            let _ = sqlx::query("PRAGMA incremental_vacuum(2000)")
                .execute(&write_db)
                .await;
            if current_ver.is_some() {
                info!(
                    previous_version = current_ver.as_deref().unwrap_or("none"),
                    new_version = CACHE_SCHEMA_VERSION,
                    "Rebuilt L2 cache_entries table after schema version bump"
                );
            }
        }

        let read_opts = SqliteConnectOptions::new()
            .filename(db_path)
            .read_only(true)
            .busy_timeout(Duration::from_secs(5))
            .pragma("temp_store", "MEMORY")
            .pragma("cache_size", "-8192")
            .pragma("mmap_size", SQLITE_MMAP_SIZE_BYTES);

        let read_db = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(read_opts)
            .await
            .context("Failed to open SQLite L2 read pool")?;

        let l1 = MokaCache::builder()
            .max_capacity(l1_max_bytes.max(1024 * 1024))
            .weigher(|k: &String, v: &Arc<CachedEntry>| -> u32 {
                (k.len() + v.body_gzip.len() + v.etag.len() + 128).min(u32::MAX as usize) as u32
            })
            .build();

        let io_stats = Arc::new(CacheIoStats::default());
        let (write_tx, write_rx) = mpsc::channel::<WriteOp>(WRITE_QUEUE_CAPACITY);
        tokio::spawn(run_l2_write_worker(
            write_db.clone(),
            io_stats.clone(),
            write_rx,
        ));

        let store = Self {
            l1,
            write_db,
            read_db,
            write_tx,
            l2_max_bytes,
            pending_touches: Arc::new(Mutex::new(HashMap::new())),
            l2_stats: Arc::new(CachedL2Stats::default()),
            last_optimize_ts: Arc::new(AtomicI64::new(unix_now())),
            health_cache: Arc::new(Mutex::new(None)),
            io_stats,
        };

        let _ = store.reconcile_l2_stats(unix_now()).await;
        Ok(store)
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
            // Past stale_until: evict from L1 and return None immediately (L2 cannot be newer than L1).
            self.l1.invalidate(key).await;
            return None;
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

    /// Read-only cache lookup used by the admin probe endpoint. Never promotes L2 rows into L1,
    /// never invalidates L1 entries, and never queues `last_hit_at` touches.
    pub async fn peek(&self, key: &str, now: i64, check_l2: bool) -> Option<CacheHit> {
        if let Some(entry) = self.l1.get(key).await {
            if entry.is_fresh(now) {
                return Some(CacheHit {
                    entry,
                    tier: CacheTier::L1,
                    is_stale: false,
                });
            }
            if entry.is_usable_stale(now) {
                return Some(CacheHit {
                    entry,
                    tier: CacheTier::L1,
                    is_stale: true,
                });
            }
            return None;
        }

        if !check_l2 {
            return None;
        }

        let entry = self.fetch_l2_row(key).await?;
        if now >= entry.stale_until {
            return None;
        }
        let is_stale = !entry.is_fresh(now);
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
            SELECT status_code, body_gzip, content_etag, fetched_at, fresh_until, stale_until, last_hit_at
            FROM cache_entries
            WHERE cache_key = ?1
            "#,
        )
        .bind(key)
        .fetch_optional(&self.read_db)
        .await;

        let row = match row {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                self.io_stats.read_errors.fetch_add(1, Ordering::Relaxed);
                warn!(error = %e, "SQLite L2 cache read failed");
                return None;
            }
        };

        let status_code: i64 = row.get("status_code");
        let body_vec: Vec<u8> = row.get("body_gzip");
        let content_etag: String = row.get("content_etag");
        let fetched_at: i64 = row.get("fetched_at");
        let fresh_until: i64 = row.get("fresh_until");
        let stale_until: i64 = row.get("stale_until");
        let last_hit_at: i64 = row.get("last_hit_at");

        Some(Arc::new(CachedEntry {
            status_code: status_code.clamp(100, 599) as u16,
            body_gzip: Bytes::from(body_vec),
            etag: content_etag,
            fetched_at,
            fresh_until,
            stale_until,
            last_hit_at: AtomicI64::new(last_hit_at),
        }))
    }

    /// Records a dirty `last_hit_at` timestamp in memory (at most once per hour per key)
    /// to be flushed in chunked SQLite write transactions.
    fn record_touch(&self, key: &str, entry: &CachedEntry, now: i64) {
        let prev = entry.last_hit_at.load(Ordering::Relaxed);
        if now - prev < LAST_HIT_TOUCH_INTERVAL_SECS {
            return;
        }
        let mut map = self
            .pending_touches
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_PENDING_TOUCHES && !map.contains_key(key) {
            return;
        }
        if entry.try_claim_touch(now) {
            map.insert(key.to_string(), now);
        }
    }

    pub fn pending_touches_len(&self) -> usize {
        self.pending_touches
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Flushes all buffered `last_hit_at` updates to SQLite in bounded chunks so write locks
    /// stay short. On transient failure, remaining touches are re-queued up to `MAX_PENDING_TOUCHES`.
    pub async fn flush_pending_touches(&self) -> u64 {
        self.flush_pending_writes().await;
        let batch: Vec<(String, i64)> = {
            let mut map = self
                .pending_touches
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if map.is_empty() {
                return 0;
            }
            std::mem::take(&mut *map).into_iter().collect()
        };

        let mut flushed = 0u64;
        let mut iter = batch.into_iter();
        loop {
            let chunk: Vec<(String, i64)> = iter.by_ref().take(TOUCH_FLUSH_CHUNK_SIZE).collect();
            if chunk.is_empty() {
                break;
            }

            let Ok(mut tx) = self.write_db.begin().await else {
                self.io_stats
                    .touch_flush_errors
                    .fetch_add(1, Ordering::Relaxed);
                warn!("Failed to start SQLite transaction for batched last_hit_at flush");
                self.requeue_touches(chunk.into_iter().chain(iter));
                return flushed;
            };

            let mut failed = false;
            for (key, ts) in &chunk {
                if let Err(e) =
                    sqlx::query("UPDATE cache_entries SET last_hit_at = ?1 WHERE cache_key = ?2")
                        .bind(*ts)
                        .bind(key)
                        .execute(&mut *tx)
                        .await
                {
                    warn!(error = %e, cache_key = %key, "Failed updating batched last_hit_at");
                    failed = true;
                    break;
                }
            }

            if failed {
                let _ = tx.rollback().await;
                self.io_stats
                    .touch_flush_errors
                    .fetch_add(1, Ordering::Relaxed);
                self.requeue_touches(chunk.into_iter().chain(iter));
                return flushed;
            }

            if let Err(e) = tx.commit().await {
                self.io_stats
                    .touch_flush_errors
                    .fetch_add(1, Ordering::Relaxed);
                warn!(error = %e, "Failed committing batched last_hit_at transaction");
                self.requeue_touches(chunk.into_iter().chain(iter));
                return flushed;
            }

            flushed += chunk.len() as u64;
        }

        if flushed > 0 {
            self.io_stats
                .touches_flushed
                .fetch_add(flushed, Ordering::Relaxed);
            debug!(flushed, "Flushed batched L2 last_hit_at touches");
        }
        flushed
    }

    fn requeue_touches<I: Iterator<Item = (String, i64)>>(&self, items: I) {
        let mut map = self
            .pending_touches
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for (k, ts) in items {
            if map.len() >= MAX_PENDING_TOUCHES && !map.contains_key(&k) {
                break;
            }
            map.entry(k)
                .and_modify(|existing| *existing = (*existing).max(ts))
                .or_insert(ts);
        }
    }

    /// Drains all queued background L2 writes so subsequent SQLite reads/mutations observe them.
    pub async fn flush_pending_writes(&self) {
        let (tx, rx) = oneshot::channel();
        if self.write_tx.send(WriteOp::Flush(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Inserts into L1 immediately and queues L2 persistence on the background batched writer.
    pub async fn put_background(&self, key: String, entry: Arc<CachedEntry>, persist_l2: bool) {
        let already_in_l1 = self.l1.contains_key(&key);
        self.l1.insert(key.clone(), entry.clone()).await;

        if !persist_l2 {
            return;
        }

        if !already_in_l1 {
            self.l2_stats.entries.fetch_add(1, Ordering::Relaxed);
        }

        let op = WriteOp::Put { key, entry };
        match self.write_tx.try_send(op) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(op)) => {
                if self.write_tx.send(op).await.is_err() {
                    self.io_stats.write_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.io_stats.write_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Inserts into L1 and waits for L2 persistence to commit when `persist_l2` is true.
    pub async fn put(&self, key: String, entry: Arc<CachedEntry>, persist_l2: bool) {
        self.put_background(key, entry, persist_l2).await;
        if persist_l2 {
            self.flush_pending_writes().await;
        }
    }

    /// Marks all cached keys in `[prefix, upper_bound)` stale (`fresh_until = 0`) in SQLite and
    /// evicts them from L1 so the next request serves `STALE` immediately and refreshes in the background.
    pub async fn mark_prefix_stale(&self, prefix: &str, upper_bound: &str) -> Result<u64> {
        self.mark_prefixes_stale(&[(prefix.to_string(), upper_bound.to_string())])
            .await
    }

    /// Marks multiple `[prefix, upper_bound)` ranges stale in bounded SQLite write transactions
    /// so large invalidation waves never starve live cache-miss writes.
    pub async fn mark_prefixes_stale(&self, ranges: &[(String, String)]) -> Result<u64> {
        if ranges.is_empty() {
            return Ok(0);
        }

        self.flush_pending_writes().await;
        let mut total_invalidated = 0u64;

        for chunk in ranges.chunks(INVALIDATE_CHUNK_SIZE) {
            let mut tx = self.write_db.begin().await?;
            let mut invalidated_keys = Vec::new();

            for (prefix, upper_bound) in chunk {
                let keys: Vec<String> = sqlx::query_scalar(
                    r#"
                    UPDATE cache_entries
                    SET fresh_until = 0
                    WHERE cache_key >= ?1 AND cache_key < ?2 AND fresh_until > 0
                    RETURNING cache_key
                    "#,
                )
                .bind(prefix)
                .bind(upper_bound)
                .fetch_all(&mut *tx)
                .await?;

                invalidated_keys.extend(keys);
            }

            tx.commit().await?;

            for k in &invalidated_keys {
                self.l1.invalidate(k).await;
            }
            total_invalidated += invalidated_keys.len() as u64;
            tokio::task::yield_now().await;
        }

        Ok(total_invalidated)
    }

    /// Marks TMDB resource keys matching `base_path`, `base_path?...`, or `base_path/...` stale
    /// in bounded transactions without matching longer numeric IDs (e.g. `/movie/550` never matches `/movie/5500`).
    pub async fn mark_tmdb_resources_stale(&self, base_paths: &[String]) -> Result<u64> {
        if base_paths.is_empty() {
            return Ok(0);
        }

        self.flush_pending_writes().await;
        let mut total_invalidated = 0u64;

        for chunk in base_paths.chunks(INVALIDATE_CHUNK_SIZE) {
            let mut tx = self.write_db.begin().await?;
            let mut invalidated_keys = Vec::new();

            for base in chunk {
                // ASCII '/' (47) + 1 == '0' (48), and '?' (63) + 1 == '@' (64).
                let slash_lo = format!("{base}/");
                let slash_hi = format!("{base}0");
                let query_lo = format!("{base}?");
                let query_hi = format!("{base}@");

                let keys: Vec<String> = sqlx::query_scalar(
                    r#"
                    UPDATE cache_entries
                    SET fresh_until = 0
                    WHERE fresh_until > 0 AND (
                        cache_key = ?1
                        OR (cache_key >= ?2 AND cache_key < ?3)
                        OR (cache_key >= ?4 AND cache_key < ?5)
                    )
                    RETURNING cache_key
                    "#,
                )
                .bind(base)
                .bind(&slash_lo)
                .bind(&slash_hi)
                .bind(&query_lo)
                .bind(&query_hi)
                .fetch_all(&mut *tx)
                .await?;

                invalidated_keys.extend(keys);
            }

            tx.commit().await?;

            for k in &invalidated_keys {
                self.l1.invalidate(k).await;
            }
            total_invalidated += invalidated_keys.len() as u64;
            tokio::task::yield_now().await;
        }

        Ok(total_invalidated)
    }

    pub async fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let val = sqlx::query_scalar("SELECT v FROM cache_meta WHERE k = ?1")
            .bind(key)
            .fetch_optional(&self.read_db)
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
        .execute(&self.write_db)
        .await?;
        Ok(())
    }

    pub async fn prune(&self, now: i64) -> Result<PruneStats> {
        let res = self.prune_inner(now).await;
        match &res {
            Ok(stats) => {
                self.io_stats.prune_ok.fetch_add(1, Ordering::Relaxed);
                self.io_stats
                    .evicted_expired
                    .fetch_add(stats.expired_deleted, Ordering::Relaxed);
                self.io_stats
                    .evicted_lru
                    .fetch_add(stats.lru_deleted, Ordering::Relaxed);
                self.io_stats.last_prune_ts.store(now, Ordering::Relaxed);
            }
            Err(_) => {
                self.io_stats.prune_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        res
    }

    async fn prune_inner(&self, now: i64) -> Result<PruneStats> {
        self.flush_pending_writes().await;
        let mut stats = PruneStats::default();

        // Delete expired rows in bounded batches so massive expiry waves never hold the write lock for seconds.
        for _ in 0..EXPIRED_DELETE_MAX_BATCHES {
            let expired = sqlx::query(
                r#"
                DELETE FROM cache_entries
                WHERE rowid IN (
                    SELECT rowid FROM cache_entries
                    WHERE stale_until < ?1
                    LIMIT ?2
                )
                "#,
            )
            .bind(now)
            .bind(EXPIRED_DELETE_BATCH_SIZE)
            .execute(&self.write_db)
            .await?;
            let n = expired.rows_affected();
            stats.expired_deleted += n;
            if n < EXPIRED_DELETE_BATCH_SIZE as u64 {
                break;
            }
        }

        // Check live (non-freelist) bytes before evicting so un-vacuumed free pages
        // never trigger unnecessary over-eviction.
        let mut live_bytes = self.live_db_bytes().await?;
        let target_bytes = (self.l2_max_bytes as f64 * 0.85) as u64;

        if live_bytes > self.l2_max_bytes {
            for _ in 0..50 {
                let deleted = sqlx::query(
                    r#"
                    DELETE FROM cache_entries
                    WHERE rowid IN (
                        SELECT rowid FROM cache_entries
                        ORDER BY last_hit_at ASC
                        LIMIT 500
                    )
                    "#,
                )
                .execute(&self.write_db)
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

        // Unconditionally inspect freelist_count so large prior deletes continue reclaiming
        // free pages in bounded chunks (~8 MiB/pass) across subsequent prune ticks.
        let freelist_pages: i64 = sqlx::query_scalar("PRAGMA freelist_count")
            .fetch_one(&self.write_db)
            .await
            .unwrap_or(0);
        if freelist_pages >= FREELIST_VACUUM_THRESHOLD_PAGES
            || (freelist_pages > 0 && (stats.expired_deleted > 0 || stats.lru_deleted > 0))
        {
            let pragma = format!("PRAGMA incremental_vacuum({INCREMENTAL_VACUUM_PAGES})");
            let _ = sqlx::query(&pragma).execute(&self.write_db).await;
        }

        // Keep WAL file size bounded under sustained read load.
        let _ = sqlx::query("PRAGMA wal_checkpoint(PASSIVE)")
            .execute(&self.write_db)
            .await;

        let last_opt = self.last_optimize_ts.load(Ordering::Relaxed);
        if now.saturating_sub(last_opt) >= OPTIMIZE_INTERVAL_SECS
            && self
                .last_optimize_ts
                .compare_exchange(last_opt, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let _ = sqlx::query("PRAGMA optimize").execute(&self.write_db).await;
        }

        let l2 = self.reconcile_l2_stats(now).await.unwrap_or_default();
        stats.db_size_bytes = l2.db_size_bytes;
        stats.freelist_bytes = l2.freelist_bytes;

        debug!(
            expired_deleted = stats.expired_deleted,
            lru_deleted = stats.lru_deleted,
            db_size_bytes = stats.db_size_bytes,
            freelist_bytes = stats.freelist_bytes,
            "Completed L2 cache prune"
        );
        Ok(stats)
    }

    pub async fn health_check(&self) -> Result<()> {
        let _: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.read_db)
            .await
            .context("SQLite health check failed")?;
        Ok(())
    }

    /// Cached 2-second wrapper around [`Self::health_check`] so unauthenticated `/healthz`
    /// traffic cannot contend with the 4-connection SQLite read pool.
    pub async fn cached_health_check(&self) -> bool {
        {
            let guard = self.health_cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((checked_at, ok)) = *guard
                && checked_at.elapsed() < HEALTH_CACHE_TTL
            {
                return ok;
            }
        }
        let ok = self.health_check().await.is_ok();
        let mut guard = self.health_cache.lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some((Instant::now(), ok));
        ok
    }

    pub async fn shutdown(&self) {
        self.flush_pending_writes().await;
        self.flush_pending_touches().await;
        self.read_db.close().await;
        if let Err(e) = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&self.write_db)
            .await
        {
            warn!(error = %e, "SQLite WAL checkpoint on shutdown failed");
        }
        self.write_db.close().await;
    }

    /// Returns cached L2 stats refreshed at most once every 30s so `/metrics` scrapes never
    /// run `SELECT COUNT(*)` against a large SQLite table on every request or stampede concurrently.
    pub async fn cached_l2_stats(&self) -> L2Stats {
        let now = unix_now();
        let last = self.l2_stats.refreshed_at.load(Ordering::Acquire);
        if now - last >= STATS_CACHE_TTL_SECS
            && self
                .l2_stats
                .refreshed_at
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            match self.refresh_l2_stats(now).await {
                Ok(fresh) => return fresh,
                Err(_) => {
                    let _ = self.l2_stats.refreshed_at.compare_exchange(
                        now,
                        last,
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                }
            }
        }
        L2Stats {
            entries: self.l2_stats.entries.load(Ordering::Relaxed),
            db_size_bytes: self.l2_stats.db_size_bytes.load(Ordering::Relaxed),
            freelist_bytes: self.l2_stats.freelist_bytes.load(Ordering::Relaxed),
        }
    }

    /// Refreshes L2 page-based byte stats in O(1) without running `SELECT COUNT(*)`.
    /// The entry counter is maintained in memory on inserts and reconciled at startup and prune.
    pub async fn refresh_l2_stats(&self, now: i64) -> Result<L2Stats> {
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&self.read_db)
            .await?;
        let freelist_count: i64 = sqlx::query_scalar("PRAGMA freelist_count")
            .fetch_one(&self.read_db)
            .await?;
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&self.read_db)
            .await?;
        let ps = page_size.max(0) as u64;
        let db_size_bytes = (page_count.max(0) as u64).saturating_mul(ps);
        let freelist_bytes = (freelist_count.max(0) as u64).saturating_mul(ps);
        let entries = self.l2_stats.entries.load(Ordering::Relaxed);

        self.l2_stats
            .db_size_bytes
            .store(db_size_bytes, Ordering::Relaxed);
        self.l2_stats
            .freelist_bytes
            .store(freelist_bytes, Ordering::Relaxed);
        self.l2_stats.refreshed_at.store(now, Ordering::Relaxed);

        Ok(L2Stats {
            entries,
            db_size_bytes,
            freelist_bytes,
        })
    }

    /// Reconciles the exact L2 entry count via `SELECT COUNT(*)` and refreshes page stats.
    pub async fn reconcile_l2_stats(&self, now: i64) -> Result<L2Stats> {
        let entries = self.entry_count().await;
        self.l2_stats.entries.store(entries, Ordering::Relaxed);
        self.refresh_l2_stats(now).await
    }

    async fn live_db_bytes(&self) -> Result<u64> {
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&self.write_db)
            .await?;
        let freelist_count: i64 = sqlx::query_scalar("PRAGMA freelist_count")
            .fetch_one(&self.write_db)
            .await?;
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&self.write_db)
            .await?;
        let used_pages = page_count.saturating_sub(freelist_count).max(0) as u64;
        Ok(used_pages.saturating_mul(page_size.max(0) as u64))
    }

    pub async fn db_size_bytes(&self) -> Result<u64> {
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&self.read_db)
            .await?;
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&self.read_db)
            .await?;
        Ok((page_count.max(0) as u64).saturating_mul(page_size.max(0) as u64))
    }

    pub async fn entry_count(&self) -> u64 {
        self.flush_pending_writes().await;
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM cache_entries")
            .fetch_one(&self.read_db)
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

    pub fn io_stats_snapshot(&self) -> CacheIoStatsSnapshot {
        CacheIoStatsSnapshot {
            evicted_expired: self.io_stats.evicted_expired.load(Ordering::Relaxed),
            evicted_lru: self.io_stats.evicted_lru.load(Ordering::Relaxed),
            prune_ok: self.io_stats.prune_ok.load(Ordering::Relaxed),
            prune_errors: self.io_stats.prune_errors.load(Ordering::Relaxed),
            last_prune_ts: self.io_stats.last_prune_ts.load(Ordering::Relaxed),
            read_errors: self.io_stats.read_errors.load(Ordering::Relaxed),
            write_errors: self.io_stats.write_errors.load(Ordering::Relaxed),
            touch_flush_errors: self.io_stats.touch_flush_errors.load(Ordering::Relaxed),
            touches_flushed: self.io_stats.touches_flushed.load(Ordering::Relaxed),
        }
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
        assert_eq!(store.pending_touches_len(), 1);

        // Flush batched touches in one transaction.
        assert_eq!(store.flush_pending_touches().await, 1);
        assert_eq!(store.pending_touches_len(), 0);

        let stored_ts: i64 = sqlx::query_scalar(
            "SELECT last_hit_at FROM cache_entries WHERE cache_key = '/configuration'",
        )
        .fetch_one(&store.read_db)
        .await
        .unwrap();
        assert_eq!(stored_ts, later_ts);
    }

    #[test]
    fn content_etag_is_stable_across_refreshes_and_changes_on_payload_change() {
        let a = CachedEntry::from_plain_json(200, br#"{"id":550}"#, 1000, 60, 60).unwrap();
        let b = CachedEntry::from_plain_json(200, br#"{"id":550}"#, 9999, 60, 60).unwrap();
        let c = CachedEntry::from_plain_json(200, br#"{"id":551}"#, 9999, 60, 60).unwrap();
        assert_eq!(a.etag(), b.etag());
        assert_ne!(a.etag(), c.etag());
        assert!(a.etag().starts_with("W/\""));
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
    async fn mark_prefix_stale_and_mark_tmdb_resources_stale_isolate_ids() {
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
            .put(
                "tvdb:/series/81189/episodes/default?page=0".to_string(),
                e(),
                true,
            )
            .await;
        store
            .put("tvdb:/series/811890/extended".to_string(), e(), true)
            .await;

        let n = store
            .mark_prefix_stale("tvdb:/series/81189/", "tvdb:/series/811890")
            .await
            .unwrap();
        assert_eq!(n, 2);

        assert!(
            store
                .get("tvdb:/series/81189/extended", now + 1, true)
                .await
                .unwrap()
                .is_stale
        );
        assert!(
            !store
                .get("tvdb:/series/811890/extended", now + 1, true)
                .await
                .unwrap()
                .is_stale
        );

        // TMDB resource invalidation: `/movie/550`, `/movie/550?language=en-US`, `/movie/550/recommendations`
        // must all become stale, while `/movie/5500` and `/movie/5500?language=en-US` stay fresh!
        store.put("/movie/550".to_string(), e(), true).await;
        store
            .put("/movie/550?language=en-US".to_string(), e(), true)
            .await;
        store
            .put("/movie/550/recommendations".to_string(), e(), true)
            .await;
        store.put("/movie/5500".to_string(), e(), true).await;
        store
            .put("/movie/5500?language=en-US".to_string(), e(), true)
            .await;

        let m = store
            .mark_tmdb_resources_stale(&["/movie/550".to_string()])
            .await
            .unwrap();
        assert_eq!(m, 3);
        assert!(
            store
                .get("/movie/550", now + 1, true)
                .await
                .unwrap()
                .is_stale
        );
        assert!(
            store
                .get("/movie/550?language=en-US", now + 1, true)
                .await
                .unwrap()
                .is_stale
        );
        assert!(
            store
                .get("/movie/550/recommendations", now + 1, true)
                .await
                .unwrap()
                .is_stale
        );
        assert!(
            !store
                .get("/movie/5500", now + 1, true)
                .await
                .unwrap()
                .is_stale
        );
        assert!(
            !store
                .get("/movie/5500?language=en-US", now + 1, true)
                .await
                .unwrap()
                .is_stale
        );
    }

    #[tokio::test]
    async fn prune_deletes_expired_and_evicts_lru_entries() {
        let dir = TempDir::new().unwrap();
        // Tiny 32 KiB L2 cap to trigger LRU eviction cleanly.
        let store = CacheStore::open(&dir.path().join("cache.db"), 4 * 1024 * 1024, 32 * 1024)
            .await
            .unwrap();

        let now = 1_700_000_000i64;
        // 1. Expired row (past stale_until).
        let expired = Arc::new(
            CachedEntry::from_plain_json(200, br#"{"expired":true}"#, now - 500, 10, 10).unwrap(),
        );
        store.put("/movie/1".to_string(), expired, true).await;

        // 2. Insert enough incompressible-ish rows to exceed 32 KiB.
        for i in 0..40u32 {
            let mut body = Vec::with_capacity(2048);
            body.extend_from_slice(br#"{"d":""#);
            for j in 0..1800u32 {
                let ch = b'a' + (((i.wrapping_mul(31) ^ j.wrapping_mul(17)) % 26) as u8);
                body.push(ch);
            }
            body.extend_from_slice(br#""}"#);
            let entry = Arc::new(
                CachedEntry::from_plain_json(200, &body, now + i64::from(i), 86400, 86400).unwrap(),
            );
            store.put(format!("/movie/{}", 100 + i), entry, true).await;
        }

        let stats = store.prune(now + 100).await.unwrap();
        assert_eq!(stats.expired_deleted, 1);
        assert!(stats.lru_deleted > 0);
        assert!(store.entry_count().await < 40);
    }

    #[tokio::test]
    async fn migrates_existing_db_to_incremental_auto_vacuum() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("legacy.db");

        // Create a legacy DB explicitly with auto_vacuum = NONE (0).
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .pragma("auto_vacuum", "NONE")
            .journal_mode(SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE dummy (id INTEGER PRIMARY KEY)")
            .execute(&pool)
            .await
            .unwrap();
        let before: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(before, 0);
        pool.close().await;

        let store = CacheStore::open(&db_path, 4 * 1024 * 1024, 16 * 1024 * 1024)
            .await
            .unwrap();
        let after: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&store.read_db)
            .await
            .unwrap();
        assert_eq!(after, 2);
        assert!(store.cached_health_check().await);
    }

    #[tokio::test]
    async fn schema_version_mismatch_rebuilds_table_cleanly() {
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

        sqlx::query("UPDATE cache_meta SET v = '2' WHERE k = 'schema_version'")
            .execute(&store.write_db)
            .await
            .unwrap();
        store.shutdown().await;

        let store2 = CacheStore::open(&db_path, 4 * 1024 * 1024, 16 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(store2.entry_count().await, 0);
        assert!(store2.health_check().await.is_ok());
    }

    #[tokio::test]
    async fn chunked_invalidation_handles_more_than_one_chunk() {
        let dir = TempDir::new().unwrap();
        let store = CacheStore::open(
            &dir.path().join("cache.db"),
            4 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .await
        .unwrap();
        let now = unix_now();
        let mut paths = Vec::with_capacity(225);
        for i in 1..=225u32 {
            let key = format!("/movie/{i}");
            let entry = Arc::new(
                CachedEntry::from_plain_json(200, br#"{"id":1}"#, now, 86400, 86400).unwrap(),
            );
            store.put(key.clone(), entry, true).await;
            paths.push(key);
        }

        let invalidated = store.mark_tmdb_resources_stale(&paths).await.unwrap();
        assert_eq!(invalidated, 225);

        let hit = store.get("/movie/225", now + 10, true).await.unwrap();
        assert!(hit.is_stale);
    }

    #[tokio::test]
    async fn put_background_batches_and_flushes_to_sqlite() {
        let dir = TempDir::new().unwrap();
        let store = CacheStore::open(
            &dir.path().join("cache.db"),
            4 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .await
        .unwrap();

        let now = unix_now();
        let mk = |body: &[u8]| {
            Arc::new(CachedEntry::from_plain_json(200, body, now, 86400, 86400).unwrap())
        };

        store
            .put_background("/movie/1".to_string(), mk(br#"{"v":1}"#), true)
            .await;
        store
            .put_background("/movie/2".to_string(), mk(br#"{"v":2}"#), true)
            .await;
        // Overwrite /movie/1 before flush; the latest payload should win.
        store
            .put_background("/movie/1".to_string(), mk(br#"{"v":99}"#), true)
            .await;
        store
            .put_background("/movie/3".to_string(), mk(br#"{"v":3}"#), true)
            .await;

        let stats = store.cached_l2_stats().await;
        assert_eq!(stats.entries, 3);

        store.flush_pending_writes().await;
        assert_eq!(store.entry_count().await, 3);

        store.l1.invalidate("/movie/1").await;
        let hit = store.get("/movie/1", now + 1, true).await.unwrap();
        assert_eq!(hit.tier, CacheTier::L2);
        assert_eq!(
            hit.entry.decompress_body().unwrap().as_ref(),
            br#"{"v":99}"#
        );
    }

    #[tokio::test]
    async fn sqlite_tuning_pragmas_are_applied() {
        let dir = TempDir::new().unwrap();
        let store = CacheStore::open(
            &dir.path().join("tuned.db"),
            4 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .await
        .unwrap();

        let mmap_size: i64 = sqlx::query_scalar("PRAGMA mmap_size")
            .fetch_one(&store.read_db)
            .await
            .unwrap();
        let journal_size_limit: i64 = sqlx::query_scalar("PRAGMA journal_size_limit")
            .fetch_one(&store.write_db)
            .await
            .unwrap();
        let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&store.read_db)
            .await
            .unwrap();
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&store.read_db)
            .await
            .unwrap();

        assert!(mmap_size > 0, "expected mmap_size > 0, got {mmap_size}");
        assert_eq!(journal_size_limit, 67_108_864);
        assert_eq!(auto_vacuum, 2);
        assert!(page_size == 8192 || page_size == 4096);
    }
}
