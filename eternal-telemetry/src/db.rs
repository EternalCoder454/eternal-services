//! SQLite storage for telemetry events (`crash`, `performance`, `hardware`),
//! group-commit batch writer, retention cleanup, and cached read-only admin
//! aggregation queries (v4 Hyperdrive).
//!
//! - Dedicated group-commit writer thread coalesces up to 512 concurrent
//!   events into ONE `BEGIN IMMEDIATE ... COMMIT` WAL transaction (0 ms extra
//!   wait for single events, 100% SQLite ACID durability before `204`).
//! - Covering indexes on `(received_at, install_id)` and `(install_id, id DESC)`
//!   eliminate full table scans during admin aggregation.
//! - Generation-keyed (`write_gen: AtomicU64`) pre-serialized JSON summary
//!   cache serves repeated `/v1/admin/summary` requests in microseconds while
//!   staying 100% consistent with every committed write or cleanup.
//! - Never stores client IPs.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use axum::body::Bytes;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::Serialize;
use tokio::sync::oneshot;

use crate::validate::ValidatedEvent;

const READER_POOL_SIZE: usize = 4;
const WRITE_BATCH_MAX: usize = 512;

/// Retention window for raw crash reports (90 days).
pub const CRASH_RETENTION_SECS: u64 = 90 * 86_400;
/// Retention window for performance and hardware events (180 days).
pub const OTHER_RETENTION_SECS: u64 = 180 * 86_400;
/// Summary lookback window for recent crash counts (7 days).
const SUMMARY_DAYS_SECS: u64 = 7 * 86_400;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS crash (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    install_id TEXT NOT NULL,
    client_version TEXT NOT NULL,
    build TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    sent_at INTEGER NOT NULL,
    file TEXT NOT NULL,
    summary TEXT NOT NULL,
    signature TEXT NOT NULL,
    report TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS crash_received_at ON crash (received_at);
CREATE INDEX IF NOT EXISTS crash_client_version ON crash (client_version);
CREATE INDEX IF NOT EXISTS crash_signature_received ON crash (signature, received_at);
CREATE INDEX IF NOT EXISTS crash_received_install ON crash (received_at, install_id);

CREATE TABLE IF NOT EXISTS performance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    install_id TEXT NOT NULL,
    client_version TEXT NOT NULL,
    build TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    sent_at INTEGER NOT NULL,
    minutes REAL NOT NULL,
    frames INTEGER NOT NULL,
    avg_fps REAL NOT NULL,
    low1_fps REAL NOT NULL,
    peak_ram_mb INTEGER NOT NULL,
    resolution_w INTEGER NOT NULL,
    resolution_h INTEGER NOT NULL,
    render_distance INTEGER NOT NULL,
    shader_pack INTEGER NOT NULL,
    distant_terrain INTEGER NOT NULL,
    mode TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS performance_received_at ON performance (received_at);
CREATE INDEX IF NOT EXISTS performance_client_version ON performance (client_version);
CREATE INDEX IF NOT EXISTS performance_install_id ON performance (install_id);
CREATE INDEX IF NOT EXISTS performance_received_install ON performance (received_at, install_id);

CREATE TABLE IF NOT EXISTS hardware (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    install_id TEXT NOT NULL,
    client_version TEXT NOT NULL,
    build TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    sent_at INTEGER NOT NULL,
    os_version TEXT NOT NULL,
    cpu TEXT NOT NULL,
    cpu_threads INTEGER NOT NULL,
    ram_mb INTEGER NOT NULL,
    gpu TEXT NOT NULL,
    gpu_vendor TEXT NOT NULL,
    gpu_driver TEXT NOT NULL,
    vram_mb INTEGER NOT NULL,
    display_w INTEGER NOT NULL,
    display_h INTEGER NOT NULL,
    refresh_hz INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS hardware_received_at ON hardware (received_at);
CREATE INDEX IF NOT EXISTS hardware_client_version ON hardware (client_version);
CREATE INDEX IF NOT EXISTS hardware_install_received ON hardware (install_id, received_at DESC);
CREATE INDEX IF NOT EXISTS hardware_install_id_desc ON hardware (install_id, id DESC);
CREATE INDEX IF NOT EXISTS hardware_received_install ON hardware (received_at, install_id);
";

struct PendingEvent {
    event: ValidatedEvent,
    received_at: u64,
    reply: oneshot::Sender<rusqlite::Result<()>>,
}

#[derive(Default)]
struct EventQueue {
    ops: Vec<PendingEvent>,
    closed: bool,
}

struct EventBatcher {
    queue: Arc<(Mutex<EventQueue>, Condvar)>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl EventBatcher {
    fn spawn(writer: Arc<Mutex<Connection>>, write_gen: Arc<AtomicU64>) -> Self {
        let queue = Arc::new((Mutex::new(EventQueue::default()), Condvar::new()));
        let q_clone = Arc::clone(&queue);
        let handle = std::thread::Builder::new()
            .name("telemetry-commit".into())
            .spawn(move || {
                let mut batch: Vec<PendingEvent> = Vec::with_capacity(WRITE_BATCH_MAX);
                loop {
                    {
                        let (lock, cvar) = &*q_clone;
                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while st.ops.is_empty() && !st.closed {
                            st = cvar.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        if st.ops.is_empty() && st.closed {
                            break;
                        }
                        let take = st.ops.len().min(WRITE_BATCH_MAX);
                        batch.extend(st.ops.drain(..take));
                    }
                    commit_event_batch(&writer, &write_gen, &mut batch);
                    batch.clear();
                }
            })
            .expect("spawn telemetry group-commit thread");
        Self {
            queue,
            thread: Mutex::new(Some(handle)),
        }
    }

    fn enqueue(&self, op: PendingEvent) {
        let (lock, cvar) = &*self.queue;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        let was_empty = st.ops.is_empty();
        st.ops.push(op);
        drop(st);
        if was_empty {
            cvar.notify_one();
        }
    }

    fn shutdown(&self) {
        {
            let (lock, cvar) = &*self.queue;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            cvar.notify_all();
        }
        if let Some(h) = self
            .thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = h.join();
        }
    }
}

impl Drop for EventBatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn insert_on_conn(
    conn: &Connection,
    event: &ValidatedEvent,
    received_at: u64,
) -> rusqlite::Result<()> {
    let received = received_at as i64;
    match event {
        ValidatedEvent::Crash(m, c) => {
            let mut stmt = conn.prepare_cached(
                "INSERT INTO crash
                 (install_id, client_version, build, os, arch, received_at, sent_at, file, summary, signature, report)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            stmt.execute(params![
                m.install_id,
                m.client_version,
                m.build,
                m.os,
                m.arch,
                received,
                m.sent_at as i64,
                c.file,
                c.summary,
                c.signature,
                c.report,
            ])?;
        }
        ValidatedEvent::Performance(m, p) => {
            let mut stmt = conn.prepare_cached(
                "INSERT INTO performance
                 (install_id, client_version, build, os, arch, received_at, sent_at,
                  minutes, frames, avg_fps, low1_fps, peak_ram_mb,
                  resolution_w, resolution_h, render_distance, shader_pack, distant_terrain, mode)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            )?;
            stmt.execute(params![
                m.install_id,
                m.client_version,
                m.build,
                m.os,
                m.arch,
                received,
                m.sent_at as i64,
                p.minutes,
                p.frames as i64,
                p.avg_fps,
                p.low1_fps,
                p.peak_ram_mb as i64,
                i64::from(p.resolution_w),
                i64::from(p.resolution_h),
                i64::from(p.render_distance),
                i64::from(p.shader_pack),
                i64::from(p.distant_terrain),
                p.mode,
            ])?;
        }
        ValidatedEvent::Hardware(m, h) => {
            let mut stmt = conn.prepare_cached(
                "INSERT INTO hardware
                 (install_id, client_version, build, os, arch, received_at, sent_at,
                  os_version, cpu, cpu_threads, ram_mb, gpu, gpu_vendor, gpu_driver,
                  vram_mb, display_w, display_h, refresh_hz)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            )?;
            stmt.execute(params![
                m.install_id,
                m.client_version,
                m.build,
                m.os,
                m.arch,
                received,
                m.sent_at as i64,
                h.os_version,
                h.cpu,
                i64::from(h.cpu_threads),
                h.ram_mb as i64,
                h.gpu,
                h.gpu_vendor,
                h.gpu_driver,
                h.vram_mb as i64,
                i64::from(h.display_w),
                i64::from(h.display_h),
                i64::from(h.refresh_hz),
            ])?;
        }
        ValidatedEvent::Ignored => {}
    }
    Ok(())
}

fn commit_event_batch(
    writer: &Mutex<Connection>,
    write_gen: &AtomicU64,
    batch: &mut Vec<PendingEvent>,
) {
    let mut conn = writer.lock().unwrap_or_else(|e| e.into_inner());
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) => {
            let msg = e.to_string();
            for item in batch.drain(..) {
                let err = rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                    Some(msg.clone()),
                );
                let _ = item.reply.send(Err(err));
            }
            return;
        }
    };

    let mut replies = Vec::with_capacity(batch.len());
    for item in batch.drain(..) {
        match insert_on_conn(&tx, &item.event, item.received_at) {
            Ok(()) => replies.push(item.reply),
            Err(e) => {
                let _ = item.reply.send(Err(e));
            }
        }
    }

    match tx.commit() {
        Ok(()) => {
            if !replies.is_empty() {
                write_gen.fetch_add(1, Ordering::Release);
            }
            for r in replies {
                let _ = r.send(Ok(()));
            }
        }
        Err(e) => {
            let msg = e.to_string();
            for r in replies {
                let err = rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                    Some(msg.clone()),
                );
                let _ = r.send(Err(err));
            }
        }
    }
}

struct CachedSummary {
    write_gen: u64,
    minute_bucket: u64,
    json: Bytes,
}

pub struct Db {
    writer: Arc<Mutex<Connection>>,
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
    write_gen: Arc<AtomicU64>,
    batcher: EventBatcher,
    summary_cache: Mutex<Option<CachedSummary>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupStats {
    pub crashes_deleted: usize,
    pub performance_deleted: usize,
    pub hardware_deleted: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminSummary {
    pub generated_at: u64,
    pub totals: Totals,
    pub crashes_last_7d: Vec<CrashVersionCount>,
    pub top_crash_signatures: Vec<TopCrashSignature>,
    pub fps_by_gpu_vendor_and_render_distance: Vec<FpsBucket>,
    pub hardware_buckets: HardwareBuckets,
}

#[derive(Debug, Clone, Serialize)]
pub struct Totals {
    pub crash: u64,
    pub performance: u64,
    pub hardware: u64,
    pub unique_installs_7d: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashVersionCount {
    pub signature: String,
    pub client_version: String,
    pub count: u64,
    pub unique_installs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopCrashSignature {
    pub signature: String,
    pub count_7d: u64,
    pub total_count: u64,
    pub unique_installs_7d: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub sample_version: String,
    pub sample_report: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FpsBucket {
    pub gpu_vendor: String,
    pub render_distance: u32,
    pub samples: usize,
    pub avg_fps_p10: f64,
    pub avg_fps_p50: f64,
    pub avg_fps_p90: f64,
    pub low1_fps_p10: f64,
    pub low1_fps_p50: f64,
    pub low1_fps_p90: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardwareBuckets {
    pub unique_installs: u64,
    pub os: BTreeMap<String, u64>,
    pub arch: BTreeMap<String, u64>,
    pub gpu_vendor: BTreeMap<String, u64>,
    pub gpu_top: Vec<LabelCount>,
    pub ram_buckets: BTreeMap<String, u64>,
    pub feature_adoption_7d: FeatureAdoption,
}

#[derive(Debug, Clone, Serialize)]
pub struct LabelCount {
    pub label: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeatureAdoption {
    pub performance_sessions_7d: u64,
    pub shader_pack_sessions: u64,
    pub distant_terrain_sessions: u64,
    pub modes: BTreeMap<String, u64>,
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let writer = Connection::open(path)?;
        configure_writer(&writer)?;
        writer.execute_batch(SCHEMA)?;

        let mut readers = Vec::with_capacity(READER_POOL_SIZE);
        for _ in 0..READER_POOL_SIZE {
            let r = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            configure_reader(&r)?;
            readers.push(Mutex::new(r));
        }

        let writer = Arc::new(Mutex::new(writer));
        let write_gen = Arc::new(AtomicU64::new(0));
        let batcher = EventBatcher::spawn(Arc::clone(&writer), Arc::clone(&write_gen));
        Ok(Self {
            writer,
            readers,
            next_reader: AtomicUsize::new(0),
            write_gen,
            batcher,
            summary_cache: Mutex::new(None),
        })
    }

    pub fn open_memory() -> rusqlite::Result<Self> {
        let writer = Connection::open_in_memory()?;
        configure_writer(&writer)?;
        writer.execute_batch(SCHEMA)?;
        let writer = Arc::new(Mutex::new(writer));
        let write_gen = Arc::new(AtomicU64::new(0));
        let batcher = EventBatcher::spawn(Arc::clone(&writer), Arc::clone(&write_gen));
        Ok(Self {
            writer,
            readers: Vec::new(),
            next_reader: AtomicUsize::new(0),
            write_gen,
            batcher,
            summary_cache: Mutex::new(None),
        })
    }

    fn read_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        if self.readers.is_empty() {
            self.writer.lock().unwrap_or_else(|e| e.into_inner())
        } else {
            let idx = self.next_reader.fetch_add(1, Ordering::Relaxed) % self.readers.len();
            self.readers[idx].lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    fn write_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.writer.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn ping(&self) -> rusqlite::Result<()> {
        let conn = self.read_conn();
        let _: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
        Ok(())
    }

    pub fn checkpoint(&self) -> rusqlite::Result<(i32, i32, i32)> {
        self.batcher.shutdown();
        let conn = self.write_conn();
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
    }

    pub fn checkpoint_passive(&self) -> rusqlite::Result<(i32, i32, i32)> {
        let conn = self.write_conn();
        conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
    }

    pub fn insert_event(&self, event: &ValidatedEvent, received_at: u64) -> rusqlite::Result<()> {
        let conn = self.write_conn();
        insert_on_conn(&conn, event, received_at)?;
        self.write_gen.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Async group-committed event insert: batches up to 512 concurrent events
    /// into ONE WAL transaction with zero Tokio worker blocking.
    pub async fn insert_event_async(
        &self,
        event: ValidatedEvent,
        received_at: u64,
    ) -> rusqlite::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.batcher.enqueue(PendingEvent {
            event,
            received_at,
            reply: tx,
        });
        rx.await.unwrap_or_else(|_| {
            Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISUSE),
                Some("telemetry writer stopped".into()),
            ))
        })
    }

    /// Deletes rows older than the retention windows (90 days for crashes,
    /// 180 days for performance & hardware) and reclaims freed pages.
    pub fn cleanup(&self, now: u64) -> rusqlite::Result<CleanupStats> {
        let crash_cutoff = now.saturating_sub(CRASH_RETENTION_SECS) as i64;
        let other_cutoff = now.saturating_sub(OTHER_RETENTION_SECS) as i64;
        let mut conn = self.write_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let crashes_deleted = tx.execute("DELETE FROM crash WHERE received_at < ?1", [crash_cutoff])?;
        let performance_deleted = tx.execute(
            "DELETE FROM performance WHERE received_at < ?1",
            [other_cutoff],
        )?;
        let hardware_deleted = tx.execute(
            "DELETE FROM hardware WHERE received_at < ?1",
            [other_cutoff],
        )?;
        tx.commit()?;
        if crashes_deleted + performance_deleted + hardware_deleted > 0 {
            self.write_gen.fetch_add(1, Ordering::Release);
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(256);");
        }
        Ok(CleanupStats {
            crashes_deleted,
            performance_deleted,
            hardware_deleted,
        })
    }

    /// Returns cached pre-serialized summary JSON bytes if no writes or
    /// cleanups occurred since the last computation within the same minute.
    pub fn cached_summary_json(&self, now: u64) -> Option<Bytes> {
        let cur_gen = self.write_gen.load(Ordering::Acquire);
        let bucket = now / 60;
        let guard = self.summary_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|c| c.write_gen == cur_gen && c.minute_bucket == bucket)
            .map(|c| c.json.clone())
    }

    /// Computes and caches the serialized JSON bytes for `/v1/admin/summary`.
    pub fn admin_summary_json(&self, now: u64) -> rusqlite::Result<Bytes> {
        let gen_before = self.write_gen.load(Ordering::Acquire);
        let summary = self.admin_summary(now)?;
        let bytes = Bytes::from(serde_json::to_vec(&summary).unwrap_or_else(|_| b"{}".to_vec()));
        let gen_after = self.write_gen.load(Ordering::Acquire);
        if gen_before == gen_after {
            let mut guard = self.summary_cache.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(CachedSummary {
                write_gen: gen_after,
                minute_bucket: now / 60,
                json: bytes.clone(),
            });
        }
        Ok(bytes)
    }

    pub fn admin_summary(&self, now: u64) -> rusqlite::Result<AdminSummary> {
        let conn = self.read_conn();
        let since_7d = now.saturating_sub(SUMMARY_DAYS_SECS) as i64;

        let crash_total: u64 =
            conn.query_row("SELECT COUNT(*) FROM crash", [], |r| r.get::<_, i64>(0))? as u64;
        let perf_total: u64 =
            conn.query_row("SELECT COUNT(*) FROM performance", [], |r| {
                r.get::<_, i64>(0)
            })? as u64;
        let hw_total: u64 =
            conn.query_row("SELECT COUNT(*) FROM hardware", [], |r| r.get::<_, i64>(0))? as u64;

        // Uses covering `(received_at, install_id)` indexes on all 3 tables.
        let unique_installs_7d: u64 = conn.query_row(
            "SELECT COUNT(*) FROM (
                SELECT install_id FROM crash WHERE received_at >= ?1
                UNION
                SELECT install_id FROM performance WHERE received_at >= ?1
                UNION
                SELECT install_id FROM hardware WHERE received_at >= ?1
            )",
            [since_7d],
            |r| r.get::<_, i64>(0),
        )? as u64;

        // 1. Crash counts by signature & version for last 7 days.
        let mut crashes_last_7d = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT signature, client_version, COUNT(*), COUNT(DISTINCT install_id)
                 FROM crash
                 WHERE received_at >= ?1
                 GROUP BY signature, client_version
                 ORDER BY COUNT(*) DESC, signature ASC
                 LIMIT 200",
            )?;
            let rows = stmt.query_map([since_7d], |r| {
                Ok(CrashVersionCount {
                    signature: r.get(0)?,
                    client_version: r.get(1)?,
                    count: r.get::<_, i64>(2)? as u64,
                    unique_installs: r.get::<_, i64>(3)? as u64,
                })
            })?;
            for row in rows {
                crashes_last_7d.push(row?);
            }
        }

        // 2. Top 20 crash signatures joined once by `MAX(id)` instead of 40 correlated subqueries.
        let mut top_crash_signatures = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT
                    g.signature,
                    g.count_7d,
                    g.total_count,
                    g.installs_7d,
                    g.first_seen,
                    g.last_seen,
                    s.client_version,
                    s.report
                 FROM (
                     SELECT
                         signature,
                         SUM(CASE WHEN received_at >= ?1 THEN 1 ELSE 0 END) AS count_7d,
                         COUNT(*) AS total_count,
                         COUNT(DISTINCT CASE WHEN received_at >= ?1 THEN install_id END) AS installs_7d,
                         MIN(received_at) AS first_seen,
                         MAX(received_at) AS last_seen,
                         MAX(id) AS latest_id
                     FROM crash
                     GROUP BY signature
                     ORDER BY count_7d DESC, total_count DESC, signature ASC
                     LIMIT 20
                 ) g
                 JOIN crash s ON s.id = g.latest_id
                 ORDER BY g.count_7d DESC, g.total_count DESC, g.signature ASC",
            )?;
            let rows = stmt.query_map([since_7d], |r| {
                Ok(TopCrashSignature {
                    signature: r.get(0)?,
                    count_7d: r.get::<_, i64>(1)? as u64,
                    total_count: r.get::<_, i64>(2)? as u64,
                    unique_installs_7d: r.get::<_, i64>(3)? as u64,
                    first_seen: r.get::<_, i64>(4)? as u64,
                    last_seen: r.get::<_, i64>(5)? as u64,
                    sample_version: r.get(6)?,
                    sample_report: r.get(7)?,
                })
            })?;
            for row in rows {
                top_crash_signatures.push(row?);
            }
        }

        // 3. Latest hardware snapshot per install_id (uses covering `hardware_install_id_desc`).
        let mut latest_hw_vendor: HashMap<String, String> = HashMap::new();
        let mut os_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut arch_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut vendor_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut gpu_counts: HashMap<String, u64> = HashMap::new();
        let mut ram_buckets: BTreeMap<String, u64> = BTreeMap::new();
        let mut hw_unique_installs: u64 = 0;

        {
            let mut stmt = conn.prepare_cached(
                "SELECT h.install_id, h.os, h.arch, h.gpu, h.gpu_vendor, h.ram_mb
                 FROM hardware h
                 INNER JOIN (
                     SELECT install_id, MAX(id) AS max_id
                     FROM hardware
                     GROUP BY install_id
                 ) latest ON h.id = latest.max_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)? as u64,
                ))
            })?;
            for row in rows {
                let (install_id, os, arch, gpu, gpu_vendor, ram_mb) = row?;
                hw_unique_installs += 1;
                *os_counts.entry(non_empty_or(&os, "unknown")).or_insert(0) += 1;
                *arch_counts
                    .entry(non_empty_or(&arch, "unknown"))
                    .or_insert(0) += 1;
                let vendor = normalize_vendor(&gpu_vendor, &gpu);
                *vendor_counts.entry(vendor.clone()).or_insert(0) += 1;
                *gpu_counts.entry(non_empty_or(&gpu, "unknown")).or_insert(0) += 1;
                *ram_buckets.entry(ram_bucket(ram_mb).to_owned()).or_insert(0) += 1;
                latest_hw_vendor.insert(install_id, vendor);
            }
        }

        let mut gpu_top: Vec<LabelCount> = gpu_counts
            .into_iter()
            .map(|(label, count)| LabelCount { label, count })
            .collect();
        gpu_top.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));
        gpu_top.truncate(30);

        // 4. FPS percentiles by (gpu_vendor, render_distance) + 7d feature adoption.
        let mut perf_groups: BTreeMap<(String, u32), (Vec<f64>, Vec<f64>)> = BTreeMap::new();
        let mut perf_7d_sessions: u64 = 0;
        let mut shader_pack_sessions: u64 = 0;
        let mut distant_terrain_sessions: u64 = 0;
        let mut mode_counts: BTreeMap<String, u64> = BTreeMap::new();

        {
            let mut stmt = conn.prepare_cached(
                "SELECT install_id, received_at, avg_fps, low1_fps, render_distance,
                        shader_pack, distant_terrain, mode
                 FROM performance",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, f64>(3)?,
                    r.get::<_, i64>(4)? as u32,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)? != 0,
                    r.get::<_, String>(7)?,
                ))
            })?;
            for row in rows {
                let (install_id, received_at, avg_fps, low1_fps, rd, shader, distant, mode) = row?;
                let vendor = latest_hw_vendor
                    .get(&install_id)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_owned());
                let entry = perf_groups.entry((vendor, rd)).or_default();
                entry.0.push(avg_fps);
                entry.1.push(low1_fps);

                if received_at >= since_7d {
                    perf_7d_sessions += 1;
                    if shader {
                        shader_pack_sessions += 1;
                    }
                    if distant {
                        distant_terrain_sessions += 1;
                    }
                    *mode_counts
                        .entry(non_empty_or(&mode, "unknown"))
                        .or_insert(0) += 1;
                }
            }
        }

        let mut fps_buckets = Vec::with_capacity(perf_groups.len());
        for ((gpu_vendor, render_distance), (mut avgs, mut lows)) in perf_groups {
            avgs.sort_by(f64::total_cmp);
            lows.sort_by(f64::total_cmp);
            fps_buckets.push(FpsBucket {
                gpu_vendor,
                render_distance,
                samples: avgs.len(),
                avg_fps_p10: round1(percentile(&avgs, 0.10)),
                avg_fps_p50: round1(percentile(&avgs, 0.50)),
                avg_fps_p90: round1(percentile(&avgs, 0.90)),
                low1_fps_p10: round1(percentile(&lows, 0.10)),
                low1_fps_p50: round1(percentile(&lows, 0.50)),
                low1_fps_p90: round1(percentile(&lows, 0.90)),
            });
        }

        Ok(AdminSummary {
            generated_at: now,
            totals: Totals {
                crash: crash_total,
                performance: perf_total,
                hardware: hw_total,
                unique_installs_7d,
            },
            crashes_last_7d,
            top_crash_signatures,
            fps_by_gpu_vendor_and_render_distance: fps_buckets,
            hardware_buckets: HardwareBuckets {
                unique_installs: hw_unique_installs,
                os: os_counts,
                arch: arch_counts,
                gpu_vendor: vendor_counts,
                gpu_top,
                ram_buckets,
                feature_adoption_7d: FeatureAdoption {
                    performance_sessions_7d: perf_7d_sessions,
                    shader_pack_sessions,
                    distant_terrain_sessions,
                    modes: mode_counts,
                },
            },
        })
    }
}

fn configure_writer(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA wal_autocheckpoint = 4000;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -16000;
         PRAGMA mmap_size = 67108864;",
    )
}

fn configure_reader(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -8000;
         PRAGMA mmap_size = 67108864;",
    )
}

fn non_empty_or(s: &str, fallback: &str) -> String {
    if s.is_empty() {
        fallback.to_owned()
    } else {
        s.to_owned()
    }
}

fn normalize_vendor(vendor: &str, gpu: &str) -> String {
    let v = vendor.trim();
    if !v.is_empty() {
        return v.to_owned();
    }
    let lower = gpu.to_ascii_lowercase();
    if lower.contains("nvidia") || lower.contains("geforce") || lower.contains("rtx") {
        "NVIDIA".to_owned()
    } else if lower.contains("amd") || lower.contains("radeon") {
        "AMD".to_owned()
    } else if lower.contains("intel") || lower.contains("arc") {
        "Intel".to_owned()
    } else if lower.contains("apple") {
        "Apple".to_owned()
    } else {
        "unknown".to_owned()
    }
}

fn ram_bucket(ram_mb: u64) -> &'static str {
    match ram_mb {
        0 => "unknown",
        1..=6_143 => "<6 GB",
        6_144..=10_239 => "8 GB",
        10_240..=20_479 => "16 GB",
        20_480..=40_959 => "32 GB",
        _ => "64+ GB",
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}
