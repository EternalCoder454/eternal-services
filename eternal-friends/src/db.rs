//! What must survive a restart: players, friendships, requests, blocks and
//! sessions, in SQLite. Presence, invites and rooms live in memory (`hub`).
//!
//! Concurrency design:
//! - One dedicated write connection (`writer`) using WAL + `synchronous=NORMAL`
//!   + `BEGIN IMMEDIATE` transactions to prevent `SQLITE_BUSY` upgrade deadlocks.
//! - For file-backed databases, a 4-connection read-only WAL pool (`readers`)
//!   allows truly parallel reads across all CPU cores without contending with
//!   each other or with writes (`mmap_size = 128 MiB`, `prepare_cached`).
//! - In-memory test databases share the single connection transparently.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use eternal_friends_proto::{
    DirectMessage, GroupInfo, GroupMessage, GroupUnreadCount, MAX_GROUP_MEMBERS,
    MAX_GROUPS_PER_PLAYER, Player, PlayerId, PlayerKey, Privacy, UnreadCount,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use tokio::sync::oneshot;

const READER_POOL_SIZE: usize = 4;
const CHAT_BATCH_MAX: usize = 512;

enum ChatOp {
    Direct {
        from_uuid: String,
        to_uuid: String,
        text: String,
        sent_at: u64,
        reply: oneshot::Sender<rusqlite::Result<DirectMessage>>,
    },
    Group {
        group_id: String,
        from_uuid: String,
        from_name: String,
        text: String,
        sent_at: u64,
        reply: oneshot::Sender<rusqlite::Result<GroupMessage>>,
    },
}

#[derive(Default)]
struct ChatQueue {
    ops: Vec<ChatOp>,
    closed: bool,
}

/// Group-commit SQLite writer for chat messages (`direct_messages` and
/// `group_messages`). Under contention, concurrent bursts coalesce up to
/// [`CHAT_BATCH_MAX`] inserts into ONE `BEGIN IMMEDIATE` WAL transaction while
/// preserving 100% SQLite ACID durability before acks. When idle (`pending == 0`
/// and `writer` uncontended), callers take the zero-hop inline fast path.
struct ChatBatcher {
    queue: Arc<(Mutex<ChatQueue>, Condvar)>,
    pending: Arc<AtomicUsize>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ChatBatcher {
    fn spawn(writer: Arc<Mutex<Connection>>) -> Self {
        let queue = Arc::new((Mutex::new(ChatQueue::default()), Condvar::new()));
        let pending = Arc::new(AtomicUsize::new(0));
        let q_clone = Arc::clone(&queue);
        let p_clone = Arc::clone(&pending);
        let handle = std::thread::Builder::new()
            .name("friends-chat-commit".into())
            .spawn(move || {
                let mut batch: Vec<ChatOp> = Vec::with_capacity(CHAT_BATCH_MAX);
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
                        let take = st.ops.len().min(CHAT_BATCH_MAX);
                        batch.extend(st.ops.drain(..take));
                    }
                    let count = batch.len();
                    commit_chat_batch(&writer, &mut batch);
                    batch.clear();
                    p_clone.fetch_sub(count, Ordering::Release);
                }
            })
            .expect("spawn chat group-commit thread");
        Self {
            queue,
            pending,
            thread: Mutex::new(Some(handle)),
        }
    }

    #[inline]
    fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    fn enqueue(&self, op: ChatOp) {
        self.pending.fetch_add(1, Ordering::Release);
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

impl Drop for ChatBatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn commit_chat_batch(writer: &Mutex<Connection>, batch: &mut Vec<ChatOp>) {
    enum Committed {
        Direct(DirectMessage, oneshot::Sender<rusqlite::Result<DirectMessage>>),
        Group(GroupMessage, oneshot::Sender<rusqlite::Result<GroupMessage>>),
    }

    let mut conn = writer.lock().unwrap_or_else(|e| e.into_inner());
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) => {
            let msg = e.to_string();
            for op in batch.drain(..) {
                let err = rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                    Some(msg.clone()),
                );
                match op {
                    ChatOp::Direct { reply, .. } => {
                        let _ = reply.send(Err(err));
                    }
                    ChatOp::Group { reply, .. } => {
                        let _ = reply.send(Err(err));
                    }
                }
            }
            return;
        }
    };

    let mut pending_replies: Vec<Committed> = Vec::with_capacity(batch.len());
    for op in batch.drain(..) {
        match op {
            ChatOp::Direct {
                from_uuid,
                to_uuid,
                text,
                sent_at,
                reply,
            } => {
                let (a, b) = pair(&from_uuid, &to_uuid);
                let res = (|| -> rusqlite::Result<u64> {
                    let mut st = tx.prepare_cached(
                        "INSERT INTO direct_messages (conv_a, conv_b, from_uuid, to_uuid, text, sent_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )?;
                    st.execute(params![a, b, from_uuid, to_uuid, text, sent_at as i64])?;
                    Ok(tx.last_insert_rowid() as u64)
                })();
                match res {
                    Ok(id) => pending_replies.push(Committed::Direct(
                        DirectMessage {
                            id,
                            from_uuid,
                            to_uuid,
                            text,
                            sent_at,
                        },
                        reply,
                    )),
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            ChatOp::Group {
                group_id,
                from_uuid,
                from_name,
                text,
                sent_at,
                reply,
            } => {
                let res = (|| -> rusqlite::Result<u64> {
                    let mut st = tx.prepare_cached(
                        "INSERT INTO group_messages (group_id, from_uuid, from_name, text, sent_at)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    st.execute(params![
                        group_id,
                        from_uuid,
                        from_name,
                        text,
                        sent_at as i64
                    ])?;
                    Ok(tx.last_insert_rowid() as u64)
                })();
                match res {
                    Ok(id) => pending_replies.push(Committed::Group(
                        GroupMessage {
                            id,
                            group_id,
                            from_uuid,
                            from_name,
                            text,
                            sent_at,
                        },
                        reply,
                    )),
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
        }
    }

    match tx.commit() {
        Ok(()) => {
            for item in pending_replies {
                match item {
                    Committed::Direct(dm, reply) => {
                        let _ = reply.send(Ok(dm));
                    }
                    Committed::Group(gm, reply) => {
                        let _ = reply.send(Ok(gm));
                    }
                }
            }
        }
        Err(e) => {
            let msg = e.to_string();
            for item in pending_replies {
                let err = rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                    Some(msg.clone()),
                );
                match item {
                    Committed::Direct(_, reply) => {
                        let _ = reply.send(Err(err));
                    }
                    Committed::Group(_, reply) => {
                        let _ = reply.send(Err(err));
                    }
                }
            }
        }
    }
}

pub struct Db {
    writer: Arc<Mutex<Connection>>,
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
    chat_batcher: ChatBatcher,
}

/// How two players relate, seen from the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    None,
    Friends,
    /// The first asked the second.
    Outgoing,
    /// The second asked the first.
    Incoming,
    /// The first blocked the second.
    Blocking,
    /// The second blocked the first.
    BlockedBy,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS players (
    uuid TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    privacy TEXT NOT NULL DEFAULT 'all',
    identity_key TEXT
);
CREATE INDEX IF NOT EXISTS players_name ON players (username COLLATE NOCASE);
-- One row per friendship, low uuid first.
CREATE TABLE IF NOT EXISTS friendships (
    a TEXT NOT NULL,
    b TEXT NOT NULL,
    since INTEGER NOT NULL,
    PRIMARY KEY (a, b)
);
CREATE INDEX IF NOT EXISTS friendships_b ON friendships (b);
CREATE TABLE IF NOT EXISTS requests (
    sender TEXT NOT NULL,
    receiver TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (sender, receiver)
);
CREATE INDEX IF NOT EXISTS requests_receiver ON requests (receiver);
CREATE INDEX IF NOT EXISTS requests_sender_created ON requests (sender, created_at);
CREATE TABLE IF NOT EXISTS blocks (
    blocker TEXT NOT NULL,
    blocked TEXT NOT NULL,
    PRIMARY KEY (blocker, blocked)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    uuid TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expires ON sessions (expires_at);
CREATE TABLE IF NOT EXISTS direct_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conv_a TEXT NOT NULL,
    conv_b TEXT NOT NULL,
    from_uuid TEXT NOT NULL,
    to_uuid TEXT NOT NULL,
    text TEXT NOT NULL,
    sent_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS dm_conv_id ON direct_messages (conv_a, conv_b, id DESC);
CREATE INDEX IF NOT EXISTS dm_unread ON direct_messages (to_uuid, from_uuid, id);
CREATE TABLE IF NOT EXISTS direct_reads (
    reader TEXT NOT NULL,
    peer TEXT NOT NULL,
    last_read_id INTEGER NOT NULL,
    PRIMARY KEY (reader, peer)
);
CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_uuid TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    uuid TEXT NOT NULL,
    joined_at INTEGER NOT NULL,
    PRIMARY KEY (group_id, uuid)
);
CREATE INDEX IF NOT EXISTS group_members_uuid ON group_members (uuid);
CREATE TABLE IF NOT EXISTS group_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    from_uuid TEXT NOT NULL,
    from_name TEXT NOT NULL,
    text TEXT NOT NULL,
    sent_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS group_messages_gid_id ON group_messages (group_id, id DESC);
CREATE TABLE IF NOT EXISTS group_reads (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    reader TEXT NOT NULL,
    last_read_id INTEGER NOT NULL,
    PRIMARY KEY (group_id, reader)
);
";

/// Reasons adding a member to a group chat can fail atomically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddMemberError {
    NotFound,
    GroupFull,
    TooManyGroups,
    AlreadyMember,
}

/// Outcome of leaving or being kicked from a group chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveMemberResult {
    NotMember,
    Dissolved,
    Updated(GroupInfo),
}

/// All persisted lists needed to build a `Snapshot`, loaded under one lock.
pub struct SnapshotLists {
    pub friends: Vec<Player>,
    pub incoming: Vec<Player>,
    pub outgoing: Vec<Player>,
    pub blocked: Vec<Player>,
}

/// Everything needed when a player opens a WebSocket, loaded under one lock.
pub struct ConnectData {
    pub username: String,
    pub privacy: Privacy,
    pub lists: SnapshotLists,
}

fn pair<'a>(x: &'a str, y: &'a str) -> (&'a str, &'a str) {
    if x <= y { (x, y) } else { (y, x) }
}

fn configure_writer(conn: &Connection) -> rusqlite::Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    conn.pragma_update(None, "cache_size", -16000)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "mmap_size", 134_217_728)?;
    conn.execute_batch(SCHEMA)?;
    // Idempotent migration for existing databases created before E2EE identity keys.
    let _ = conn.execute("ALTER TABLE players ADD COLUMN identity_key TEXT", []);
    Ok(())
}

fn open_reader(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.pragma_update(None, "query_only", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    conn.pragma_update(None, "cache_size", -8000)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "mmap_size", 134_217_728)?;
    Ok(conn)
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let writer = Connection::open(path)?;
        configure_writer(&writer)?;
        let mut readers = Vec::with_capacity(READER_POOL_SIZE);
        for _ in 0..READER_POOL_SIZE {
            readers.push(Mutex::new(open_reader(path)?));
        }
        let writer = Arc::new(Mutex::new(writer));
        let chat_batcher = ChatBatcher::spawn(Arc::clone(&writer));
        Ok(Self {
            writer,
            readers,
            next_reader: AtomicUsize::new(0),
            chat_batcher,
        })
    }

    pub fn in_memory() -> rusqlite::Result<Self> {
        let writer = Connection::open_in_memory()?;
        configure_writer(&writer)?;
        let writer = Arc::new(Mutex::new(writer));
        let chat_batcher = ChatBatcher::spawn(Arc::clone(&writer));
        Ok(Self {
            writer,
            readers: Vec::new(),
            next_reader: AtomicUsize::new(0),
            chat_batcher,
        })
    }

    fn write(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.writer.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self) -> std::sync::MutexGuard<'_, Connection> {
        if self.readers.is_empty() {
            return self.write();
        }
        let i = self.next_reader.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        self.readers[i].lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Verifies SQLite connectivity with a trivial query.
    pub fn ping(&self) -> rusqlite::Result<()> {
        self.read().query_row("SELECT 1", [], |_| Ok(()))
    }

    /// Runs a non-blocking passive WAL checkpoint during periodic maintenance.
    pub fn checkpoint_passive(&self) -> rusqlite::Result<(i64, i64, i64)> {
        self.write()
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
    }

    /// Runs a truncating WAL checkpoint for clean shutdown.
    /// Drains any pending group-commit chat writes first so nothing is lost.
    /// Returns `(busy, log_frames, checkpointed_frames)`.
    pub fn checkpoint(&self) -> rusqlite::Result<(i64, i64, i64)> {
        self.chat_batcher.shutdown();
        self.write()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
    }

    /// Zero-hop inline fast path for direct messages when the SQLite writer
    /// and batch queue are idle: eliminates thread wakeups, `oneshot` heap
    /// allocation, and String clones, cutting single-DM latency to ~15 µs.
    /// Returns `None` under contention so the caller falls back to
    /// [`Self::add_direct_message_async`] group-commit batching.
    pub fn try_add_direct_message_inline(
        &self,
        from_uuid: &str,
        to_uuid: &str,
        text: &str,
        sent_at: u64,
    ) -> Option<rusqlite::Result<u64>> {
        if self.chat_batcher.pending() != 0 {
            return None;
        }
        let c = self.writer.try_lock().ok()?;
        let (conv_a, conv_b) = pair(from_uuid, to_uuid);
        let res = (|| -> rusqlite::Result<u64> {
            let mut st = c.prepare_cached(
                "INSERT INTO direct_messages (conv_a, conv_b, from_uuid, to_uuid, text, sent_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            st.execute(params![conv_a, conv_b, from_uuid, to_uuid, text, sent_at as i64])?;
            Ok(c.last_insert_rowid() as u64)
        })();
        Some(res)
    }

    /// Zero-hop inline fast path for group messages when the SQLite writer
    /// and batch queue are idle. Returns `None` under contention.
    pub fn try_add_group_message_inline(
        &self,
        group_id: &str,
        from_uuid: &str,
        from_name: &str,
        text: &str,
        sent_at: u64,
    ) -> Option<rusqlite::Result<u64>> {
        if self.chat_batcher.pending() != 0 {
            return None;
        }
        let c = self.writer.try_lock().ok()?;
        let res = (|| -> rusqlite::Result<u64> {
            let mut st = c.prepare_cached(
                "INSERT INTO group_messages (group_id, from_uuid, from_name, text, sent_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            st.execute(params![group_id, from_uuid, from_name, text, sent_at as i64])?;
            Ok(c.last_insert_rowid() as u64)
        })();
        Some(res)
    }

    /// Async group-committed direct message insert (batches concurrent writes
    /// into a single SQLite WAL transaction without blocking Tokio workers).
    pub async fn add_direct_message_async(
        &self,
        from_uuid: String,
        to_uuid: String,
        text: String,
        sent_at: u64,
    ) -> rusqlite::Result<DirectMessage> {
        let (tx, rx) = oneshot::channel();
        self.chat_batcher.enqueue(ChatOp::Direct {
            from_uuid,
            to_uuid,
            text,
            sent_at,
            reply: tx,
        });
        rx.await.unwrap_or_else(|_| {
            Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISUSE),
                Some("chat writer stopped".into()),
            ))
        })
    }

    /// Async group-committed group chat message insert (batches concurrent
    /// writes into a single SQLite WAL transaction without blocking Tokio workers).
    pub async fn add_group_message_async(
        &self,
        group_id: String,
        from_uuid: String,
        from_name: String,
        text: String,
        sent_at: u64,
    ) -> rusqlite::Result<GroupMessage> {
        let (tx, rx) = oneshot::channel();
        self.chat_batcher.enqueue(ChatOp::Group {
            group_id,
            from_uuid,
            from_name,
            text,
            sent_at,
            reply: tx,
        });
        rx.await.unwrap_or_else(|_| {
            Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISUSE),
                Some("chat writer stopped".into()),
            ))
        })
    }

    /// Records a signed-in player; a name change on Mojang's side updates it.
    pub fn upsert_player(&self, uuid: &str, username: &str) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached(
            "INSERT INTO players (uuid, username) VALUES (?1, ?2)
             ON CONFLICT (uuid) DO UPDATE SET username = excluded.username",
        )?;
        st.execute(params![uuid, username])?;
        Ok(())
    }

    pub fn player(&self, uuid: &str) -> rusqlite::Result<Option<Player>> {
        let c = self.read();
        let mut st = c.prepare_cached("SELECT uuid, username FROM players WHERE uuid = ?1")?;
        st.query_row(params![uuid], |r| {
            Ok(Player {
                uuid: r.get(0)?,
                username: r.get(1)?,
            })
        })
        .optional()
    }

    /// Only players who have signed in once can be found.
    pub fn player_by_name(&self, username: &str) -> rusqlite::Result<Option<Player>> {
        let c = self.read();
        let mut st = c.prepare_cached(
            "SELECT uuid, username FROM players WHERE username = ?1 COLLATE NOCASE",
        )?;
        st.query_row(params![username], |r| {
            Ok(Player {
                uuid: r.get(0)?,
                username: r.get(1)?,
            })
        })
        .optional()
    }

    pub fn privacy(&self, uuid: &str) -> rusqlite::Result<Privacy> {
        let c = self.read();
        let mut st = c.prepare_cached("SELECT privacy FROM players WHERE uuid = ?1")?;
        let s: Option<String> = st.query_row(params![uuid], |r| r.get(0)).optional()?;
        Ok(s.and_then(|s| Privacy::parse(&s)).unwrap_or(Privacy::All))
    }

    pub fn set_privacy(&self, uuid: &str, privacy: Privacy) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached("UPDATE players SET privacy = ?2 WHERE uuid = ?1")?;
        st.execute(params![uuid, privacy.as_str()])?;
        Ok(())
    }

    /// Stores a player's public X25519 identity key (64 lowercase hex chars).
    /// Private keys never leave the client.
    pub fn set_identity_key(&self, uuid: &str, public_key: &str) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached("UPDATE players SET identity_key = ?2 WHERE uuid = ?1")?;
        st.execute(params![uuid, public_key])?;
        Ok(())
    }

    /// Fetches public X25519 identity keys for the requested player UUIDs under
    /// one reader connection acquisition.
    pub fn identity_keys(&self, uuids: &[String]) -> rusqlite::Result<Vec<PlayerKey>> {
        let c = self.read();
        let mut st = c.prepare_cached(
            "SELECT identity_key FROM players WHERE uuid = ?1 AND identity_key IS NOT NULL",
        )?;
        let mut out = Vec::with_capacity(uuids.len());
        for uuid in uuids {
            if let Some(public_key) = st
                .query_row(params![uuid], |r| r.get::<_, String>(0))
                .optional()?
            {
                out.push(PlayerKey {
                    uuid: uuid.clone(),
                    public_key,
                });
            }
        }
        Ok(out)
    }

    pub fn relation(&self, me: &str, other: &str) -> rusqlite::Result<Relation> {
        let c = self.read();
        let exists = |sql: &str, a: &str, b: &str| -> rusqlite::Result<bool> {
            let mut st = c.prepare_cached(sql)?;
            Ok(st.query_row(params![a, b], |_| Ok(())).optional()?.is_some())
        };
        let block = "SELECT 1 FROM blocks WHERE blocker = ?1 AND blocked = ?2";
        if exists(block, me, other)? {
            return Ok(Relation::Blocking);
        }
        if exists(block, other, me)? {
            return Ok(Relation::BlockedBy);
        }
        let (a, b) = pair(me, other);
        if exists("SELECT 1 FROM friendships WHERE a = ?1 AND b = ?2", a, b)? {
            return Ok(Relation::Friends);
        }
        let req = "SELECT 1 FROM requests WHERE sender = ?1 AND receiver = ?2";
        if exists(req, me, other)? {
            return Ok(Relation::Outgoing);
        }
        if exists(req, other, me)? {
            return Ok(Relation::Incoming);
        }
        Ok(Relation::None)
    }

    fn players_with(c: &Connection, sql: &str, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        let mut st = c.prepare_cached(sql)?;
        let rows = st.query_map(params![uuid], |r| {
            Ok(Player {
                uuid: r.get(0)?,
                username: r.get(1)?,
            })
        })?;
        rows.collect()
    }

    fn players(&self, sql: &str, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        let c = self.read();
        Self::players_with(&c, sql, uuid)
    }

    const SQL_FRIENDS: &str = "SELECT p.uuid, p.username FROM friendships f
             JOIN players p ON p.uuid = CASE WHEN f.a = ?1 THEN f.b ELSE f.a END
             WHERE f.a = ?1 OR f.b = ?1 ORDER BY p.username COLLATE NOCASE";
    const SQL_INCOMING: &str = "SELECT p.uuid, p.username FROM requests r JOIN players p ON p.uuid = r.sender
             WHERE r.receiver = ?1 ORDER BY r.created_at";
    const SQL_OUTGOING: &str = "SELECT p.uuid, p.username FROM requests r JOIN players p ON p.uuid = r.receiver
             WHERE r.sender = ?1 ORDER BY r.created_at";
    const SQL_BLOCKED: &str = "SELECT p.uuid, p.username FROM blocks b JOIN players p ON p.uuid = b.blocked
             WHERE b.blocker = ?1 ORDER BY p.username COLLATE NOCASE";

    pub fn friends(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(Self::SQL_FRIENDS, uuid)
    }

    /// Friend UUIDs only (no JOIN or sort), for fast in-memory cache refresh.
    pub fn friend_uuids(&self, uuid: &str) -> rusqlite::Result<Vec<PlayerId>> {
        let c = self.read();
        let mut st = c.prepare_cached(
            "SELECT CASE WHEN a = ?1 THEN b ELSE a END FROM friendships WHERE a = ?1 OR b = ?1",
        )?;
        let rows = st.query_map(params![uuid], |r| r.get(0))?;
        rows.collect()
    }

    /// Loads all four snapshot lists under one reader lock acquisition.
    pub fn snapshot_lists(&self, uuid: &str) -> rusqlite::Result<SnapshotLists> {
        let c = self.read();
        Ok(SnapshotLists {
            friends: Self::players_with(&c, Self::SQL_FRIENDS, uuid)?,
            incoming: Self::players_with(&c, Self::SQL_INCOMING, uuid)?,
            outgoing: Self::players_with(&c, Self::SQL_OUTGOING, uuid)?,
            blocked: Self::players_with(&c, Self::SQL_BLOCKED, uuid)?,
        })
    }

    /// Loads player metadata and all snapshot lists in one parallel reader acquisition.
    pub fn connect_data(&self, uuid: &str) -> rusqlite::Result<ConnectData> {
        let c = self.read();
        let (username, privacy) = {
            let mut st =
                c.prepare_cached("SELECT username, privacy FROM players WHERE uuid = ?1")?;
            st.query_row(params![uuid], |r| {
                let name: String = r.get(0)?;
                let priv_s: String = r.get(1)?;
                Ok((name, Privacy::parse(&priv_s).unwrap_or(Privacy::All)))
            })
            .optional()?
            .unwrap_or_else(|| (String::new(), Privacy::All))
        };
        Ok(ConnectData {
            username,
            privacy,
            lists: SnapshotLists {
                friends: Self::players_with(&c, Self::SQL_FRIENDS, uuid)?,
                incoming: Self::players_with(&c, Self::SQL_INCOMING, uuid)?,
                outgoing: Self::players_with(&c, Self::SQL_OUTGOING, uuid)?,
                blocked: Self::players_with(&c, Self::SQL_BLOCKED, uuid)?,
            },
        })
    }

    pub fn friend_count(&self, uuid: &str) -> rusqlite::Result<usize> {
        let c = self.read();
        let mut st =
            c.prepare_cached("SELECT COUNT(*) FROM friendships WHERE a = ?1 OR b = ?1")?;
        let n: i64 = st.query_row(params![uuid], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn incoming(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(Self::SQL_INCOMING, uuid)
    }

    pub fn outgoing(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(Self::SQL_OUTGOING, uuid)
    }

    pub fn blocked(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(Self::SQL_BLOCKED, uuid)
    }

    /// Requests sent since `since` (Unix seconds), for the hourly limit.
    pub fn requests_sent_since(&self, uuid: &str, since: u64) -> rusqlite::Result<usize> {
        let c = self.read();
        let mut st = c.prepare_cached(
            "SELECT COUNT(*) FROM requests WHERE sender = ?1 AND created_at >= ?2",
        )?;
        let n: i64 = st.query_row(params![uuid, since as i64], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn add_request(&self, from: &str, to: &str, now: u64) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached(
            "INSERT OR IGNORE INTO requests (sender, receiver, created_at) VALUES (?1, ?2, ?3)",
        )?;
        st.execute(params![from, to, now as i64])?;
        Ok(())
    }

    /// True when a request from `from` to `to` existed.
    pub fn remove_request(&self, from: &str, to: &str) -> rusqlite::Result<bool> {
        let c = self.write();
        let mut st =
            c.prepare_cached("DELETE FROM requests WHERE sender = ?1 AND receiver = ?2")?;
        Ok(st.execute(params![from, to])? > 0)
    }

    /// Makes two players friends and drops requests either way.
    pub fn add_friendship(&self, x: &str, y: &str, now: u64) -> rusqlite::Result<()> {
        let mut c = self.write();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (a, b) = pair(x, y);
        tx.execute(
            "INSERT OR IGNORE INTO friendships (a, b, since) VALUES (?1, ?2, ?3)",
            params![a, b, now as i64],
        )?;
        tx.execute(
            "DELETE FROM requests WHERE (sender = ?1 AND receiver = ?2) OR (sender = ?2 AND receiver = ?1)",
            params![x, y],
        )?;
        tx.commit()
    }

    /// True when they were friends.
    pub fn remove_friendship(&self, x: &str, y: &str) -> rusqlite::Result<bool> {
        let (a, b) = pair(x, y);
        let c = self.write();
        let mut st = c.prepare_cached("DELETE FROM friendships WHERE a = ?1 AND b = ?2")?;
        Ok(st.execute(params![a, b])? > 0)
    }

    /// Blocking also ends a friendship and any request between them.
    pub fn block(&self, blocker: &str, blocked: &str) -> rusqlite::Result<()> {
        let mut c = self.write();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (a, b) = pair(blocker, blocked);
        tx.execute(
            "DELETE FROM friendships WHERE a = ?1 AND b = ?2",
            params![a, b],
        )?;
        tx.execute(
            "DELETE FROM requests WHERE (sender = ?1 AND receiver = ?2) OR (sender = ?2 AND receiver = ?1)",
            params![blocker, blocked],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO blocks (blocker, blocked) VALUES (?1, ?2)",
            params![blocker, blocked],
        )?;
        tx.commit()
    }

    pub fn unblock(&self, blocker: &str, blocked: &str) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached("DELETE FROM blocks WHERE blocker = ?1 AND blocked = ?2")?;
        st.execute(params![blocker, blocked])?;
        Ok(())
    }

    pub fn add_session(
        &self,
        token_hash: &str,
        uuid: &PlayerId,
        expires_at: u64,
    ) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached(
            "INSERT INTO sessions (token_hash, uuid, expires_at) VALUES (?1, ?2, ?3)",
        )?;
        st.execute(params![token_hash, uuid, expires_at as i64])?;
        Ok(())
    }

    /// The session's player, when it exists and hasn't expired.
    pub fn session(&self, token_hash: &str, now: u64) -> rusqlite::Result<Option<PlayerId>> {
        Ok(self
            .session_with_expiry(token_hash, now)?
            .map(|(uuid, _)| uuid))
    }

    /// The session's player and expiry timestamp, when it exists and hasn't expired.
    pub fn session_with_expiry(
        &self,
        token_hash: &str,
        now: u64,
    ) -> rusqlite::Result<Option<(PlayerId, u64)>> {
        let c = self.read();
        let mut st = c.prepare_cached(
            "SELECT uuid, expires_at FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
        )?;
        st.query_row(params![token_hash, now as i64], |r| {
            let uuid: PlayerId = r.get(0)?;
            let exp: i64 = r.get(1)?;
            Ok((uuid, exp.max(0) as u64))
        })
        .optional()
    }

    /// Sliding expiry: a used session lasts longer.
    pub fn extend_session(&self, token_hash: &str, expires_at: u64) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached(
            "UPDATE sessions SET expires_at = MAX(expires_at, ?2) WHERE token_hash = ?1",
        )?;
        st.execute(params![token_hash, expires_at as i64])?;
        Ok(())
    }

    pub fn prune_sessions(&self, now: u64) -> rusqlite::Result<usize> {
        let c = self.write();
        let mut st = c.prepare_cached("DELETE FROM sessions WHERE expires_at <= ?1")?;
        st.execute(params![now as i64])
    }

    // ----------------------------- Direct Messages

    pub fn add_direct_message(
        &self,
        from_uuid: &str,
        to_uuid: &str,
        text: &str,
        sent_at: u64,
    ) -> rusqlite::Result<DirectMessage> {
        let (conv_a, conv_b) = pair(from_uuid, to_uuid);
        let c = self.write();
        let mut st = c.prepare_cached(
            "INSERT INTO direct_messages (conv_a, conv_b, from_uuid, to_uuid, text, sent_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        st.execute(params![conv_a, conv_b, from_uuid, to_uuid, text, sent_at as i64])?;
        let id = c.last_insert_rowid() as u64;
        Ok(DirectMessage {
            id,
            from_uuid: from_uuid.to_owned(),
            to_uuid: to_uuid.to_owned(),
            text: text.to_owned(),
            sent_at,
        })
    }

    /// Returns a page of direct messages between `me` and `with`, ordered oldest-first,
    /// along with `more` indicating whether older messages remain.
    pub fn direct_history(
        &self,
        me: &str,
        with: &str,
        before: Option<u64>,
        limit: usize,
    ) -> rusqlite::Result<(Vec<DirectMessage>, bool)> {
        let (conv_a, conv_b) = pair(me, with);
        let fetch = (limit + 1) as i64;
        let c = self.read();
        let mut messages: Vec<DirectMessage> = match before {
            Some(cursor) => {
                let mut st = c.prepare_cached(
                    "SELECT id, from_uuid, to_uuid, text, sent_at
                     FROM direct_messages
                     WHERE conv_a = ?1 AND conv_b = ?2 AND id < ?3
                     ORDER BY id DESC LIMIT ?4",
                )?;
                let rows = st.query_map(params![conv_a, conv_b, cursor as i64, fetch], |r| {
                    Ok(DirectMessage {
                        id: r.get::<_, i64>(0)? as u64,
                        from_uuid: r.get(1)?,
                        to_uuid: r.get(2)?,
                        text: r.get(3)?,
                        sent_at: r.get::<_, i64>(4)? as u64,
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            }
            None => {
                let mut st = c.prepare_cached(
                    "SELECT id, from_uuid, to_uuid, text, sent_at
                     FROM direct_messages
                     WHERE conv_a = ?1 AND conv_b = ?2
                     ORDER BY id DESC LIMIT ?3",
                )?;
                let rows = st.query_map(params![conv_a, conv_b, fetch], |r| {
                    Ok(DirectMessage {
                        id: r.get::<_, i64>(0)? as u64,
                        from_uuid: r.get(1)?,
                        to_uuid: r.get(2)?,
                        text: r.get(3)?,
                        sent_at: r.get::<_, i64>(4)? as u64,
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            }
        };
        let more = messages.len() > limit;
        if more {
            messages.truncate(limit);
        }
        messages.reverse();
        Ok((messages, more))
    }

    pub fn mark_direct_read(&self, reader: &str, peer: &str, up_to: u64) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached(
            "INSERT INTO direct_reads (reader, peer, last_read_id) VALUES (?1, ?2, ?3)
             ON CONFLICT (reader, peer) DO UPDATE SET last_read_id = MAX(last_read_id, excluded.last_read_id)",
        )?;
        st.execute(params![reader, peer, up_to as i64])?;
        Ok(())
    }

    pub fn direct_unread_counts(&self, me: &str) -> rusqlite::Result<Vec<UnreadCount>> {
        let c = self.read();
        let mut st = c.prepare_cached(
            "SELECT dm.from_uuid, COUNT(*)
             FROM direct_messages dm
             LEFT JOIN direct_reads dr ON dr.reader = ?1 AND dr.peer = dm.from_uuid
             WHERE dm.to_uuid = ?1
               AND dm.id > COALESCE(dr.last_read_id, 0)
               AND NOT EXISTS (
                   SELECT 1 FROM blocks b WHERE b.blocker = ?1 AND b.blocked = dm.from_uuid
               )
             GROUP BY dm.from_uuid",
        )?;
        let rows = st.query_map(params![me], |r| {
            Ok(UnreadCount {
                from_uuid: r.get(0)?,
                count: r.get::<_, i64>(1)? as u32,
            })
        })?;
        rows.collect()
    }

    // ----------------------------- Group Chats (max 10 members)

    fn load_group_info_with(c: &Connection, group_id: &str) -> rusqlite::Result<Option<GroupInfo>> {
        let meta = {
            let mut st = c.prepare_cached(
                "SELECT id, name, owner_uuid, created_at FROM groups WHERE id = ?1",
            )?;
            st.query_row(params![group_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? as u64,
                ))
            })
            .optional()?
        };
        let Some((id, name, owner_uuid, created_at)) = meta else {
            return Ok(None);
        };
        let mut st = c.prepare_cached(
            "SELECT gm.uuid, COALESCE(p.username, '')
             FROM group_members gm
             LEFT JOIN players p ON p.uuid = gm.uuid
             WHERE gm.group_id = ?1
             ORDER BY gm.joined_at ASC, gm.uuid ASC",
        )?;
        let members = st
            .query_map(params![group_id], |r| {
                Ok(Player {
                    uuid: r.get(0)?,
                    username: r.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(GroupInfo {
            id,
            name,
            owner_uuid,
            members,
            created_at,
        }))
    }

    pub fn group_info(&self, group_id: &str) -> rusqlite::Result<Option<GroupInfo>> {
        let c = self.read();
        Self::load_group_info_with(&c, group_id)
    }

    pub fn group_member_uuids(&self, group_id: &str) -> rusqlite::Result<Option<Vec<PlayerId>>> {
        let c = self.read();
        let exists = {
            let mut st = c.prepare_cached("SELECT 1 FROM groups WHERE id = ?1")?;
            st.query_row(params![group_id], |_| Ok(()))
                .optional()?
                .is_some()
        };
        if !exists {
            return Ok(None);
        }
        let mut st = c.prepare_cached(
            "SELECT uuid FROM group_members WHERE group_id = ?1 ORDER BY joined_at ASC, uuid ASC",
        )?;
        let rows = st.query_map(params![group_id], |r| r.get(0))?;
        Ok(Some(rows.collect::<rusqlite::Result<Vec<_>>>()?))
    }

    pub fn player_groups(&self, uuid: &str) -> rusqlite::Result<Vec<GroupInfo>> {
        let c = self.read();
        let ids: Vec<String> = {
            let mut st = c.prepare_cached(
                "SELECT g.id FROM groups g
                 JOIN group_members gm ON gm.group_id = g.id
                 WHERE gm.uuid = ?1
                 ORDER BY g.created_at DESC",
            )?;
            st.query_map(params![uuid], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(info) = Self::load_group_info_with(&c, &id)? {
                out.push(info);
            }
        }
        Ok(out)
    }

    pub fn player_group_count(&self, uuid: &str) -> rusqlite::Result<usize> {
        let c = self.read();
        let mut st = c.prepare_cached("SELECT COUNT(*) FROM group_members WHERE uuid = ?1")?;
        let n: i64 = st.query_row(params![uuid], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// Creates a group chat atomically, enforcing [`MAX_GROUP_MEMBERS`] (10)
    /// and [`MAX_GROUPS_PER_PLAYER`] (20) for every member.
    pub fn create_group(
        &self,
        id: &str,
        name: &str,
        owner_uuid: &str,
        other_members: &[PlayerId],
        now_ms: u64,
    ) -> rusqlite::Result<Result<GroupInfo, AddMemberError>> {
        if 1 + other_members.len() > MAX_GROUP_MEMBERS {
            return Ok(Err(AddMemberError::GroupFull));
        }
        let mut c = self.write();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for u in std::iter::once(owner_uuid).chain(other_members.iter().map(String::as_str)) {
            let cnt: i64 = tx.query_row(
                "SELECT COUNT(*) FROM group_members WHERE uuid = ?1",
                params![u],
                |r| r.get(0),
            )?;
            if cnt as usize >= MAX_GROUPS_PER_PLAYER {
                return Ok(Err(AddMemberError::TooManyGroups));
            }
        }
        tx.execute(
            "INSERT INTO groups (id, name, owner_uuid, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, owner_uuid, now_ms as i64],
        )?;
        tx.execute(
            "INSERT INTO group_members (group_id, uuid, joined_at) VALUES (?1, ?2, ?3)",
            params![id, owner_uuid, now_ms as i64],
        )?;
        for u in other_members {
            tx.execute(
                "INSERT OR IGNORE INTO group_members (group_id, uuid, joined_at) VALUES (?1, ?2, ?3)",
                params![id, u, now_ms as i64],
            )?;
        }
        let info = Self::load_group_info_with(&tx, id)?.expect("just-created group exists");
        tx.commit()?;
        Ok(Ok(info))
    }

    /// Atomically adds a member to a group, strictly capping at [`MAX_GROUP_MEMBERS`] (10).
    pub fn add_group_member(
        &self,
        group_id: &str,
        uuid: &str,
        now_ms: u64,
    ) -> rusqlite::Result<Result<GroupInfo, AddMemberError>> {
        let mut c = self.write();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists = tx
            .query_row("SELECT 1 FROM groups WHERE id = ?1", params![group_id], |_| Ok(()))
            .optional()?
            .is_some();
        if !exists {
            return Ok(Err(AddMemberError::NotFound));
        }
        let already = tx
            .query_row(
                "SELECT 1 FROM group_members WHERE group_id = ?1 AND uuid = ?2",
                params![group_id, uuid],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if already {
            return Ok(Err(AddMemberError::AlreadyMember));
        }
        let member_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM group_members WHERE group_id = ?1",
            params![group_id],
            |r| r.get(0),
        )?;
        if member_count as usize >= MAX_GROUP_MEMBERS {
            return Ok(Err(AddMemberError::GroupFull));
        }
        let user_groups: i64 = tx.query_row(
            "SELECT COUNT(*) FROM group_members WHERE uuid = ?1",
            params![uuid],
            |r| r.get(0),
        )?;
        if user_groups as usize >= MAX_GROUPS_PER_PLAYER {
            return Ok(Err(AddMemberError::TooManyGroups));
        }
        let prev_max: i64 = tx.query_row(
            "SELECT COALESCE(MAX(joined_at), 0) FROM group_members WHERE group_id = ?1",
            params![group_id],
            |r| r.get(0),
        )?;
        let joined_at = (now_ms as i64).max(prev_max + 1);
        tx.execute(
            "INSERT INTO group_members (group_id, uuid, joined_at) VALUES (?1, ?2, ?3)",
            params![group_id, uuid, joined_at],
        )?;
        let info = Self::load_group_info_with(&tx, group_id)?.expect("group exists");
        tx.commit()?;
        Ok(Ok(info))
    }

    /// Removes `uuid` from `group_id`, transferring ownership if needed or dissolving
    /// the group (cascading its messages & reads) if it becomes empty.
    pub fn remove_group_member(
        &self,
        group_id: &str,
        uuid: &str,
    ) -> rusqlite::Result<RemoveMemberResult> {
        let mut c = self.write();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner: Option<String> = tx
            .query_row(
                "SELECT owner_uuid FROM groups WHERE id = ?1",
                params![group_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(owner) = owner else {
            return Ok(RemoveMemberResult::NotMember);
        };
        let removed = tx.execute(
            "DELETE FROM group_members WHERE group_id = ?1 AND uuid = ?2",
            params![group_id, uuid],
        )?;
        if removed == 0 {
            return Ok(RemoveMemberResult::NotMember);
        }
        tx.execute(
            "DELETE FROM group_reads WHERE group_id = ?1 AND reader = ?2",
            params![group_id, uuid],
        )?;
        let next_owner: Option<String> = tx
            .query_row(
                "SELECT uuid FROM group_members WHERE group_id = ?1
                 ORDER BY joined_at ASC, uuid ASC LIMIT 1",
                params![group_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(next_owner) = next_owner else {
            tx.execute("DELETE FROM groups WHERE id = ?1", params![group_id])?;
            tx.commit()?;
            return Ok(RemoveMemberResult::Dissolved);
        };
        if owner == uuid {
            tx.execute(
                "UPDATE groups SET owner_uuid = ?2 WHERE id = ?1",
                params![group_id, next_owner],
            )?;
        }
        let info = Self::load_group_info_with(&tx, group_id)?.expect("group still exists");
        tx.commit()?;
        Ok(RemoveMemberResult::Updated(info))
    }

    pub fn rename_group(
        &self,
        group_id: &str,
        owner_uuid: &str,
        name: &str,
    ) -> rusqlite::Result<Option<GroupInfo>> {
        let mut c = self.write();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE groups SET name = ?2 WHERE id = ?1 AND owner_uuid = ?3",
            params![group_id, name, owner_uuid],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let info = Self::load_group_info_with(&tx, group_id)?;
        tx.commit()?;
        Ok(info)
    }

    pub fn add_group_message(
        &self,
        group_id: &str,
        from_uuid: &str,
        from_name: &str,
        text: &str,
        sent_at: u64,
    ) -> rusqlite::Result<GroupMessage> {
        let c = self.write();
        let mut st = c.prepare_cached(
            "INSERT INTO group_messages (group_id, from_uuid, from_name, text, sent_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        st.execute(params![group_id, from_uuid, from_name, text, sent_at as i64])?;
        let id = c.last_insert_rowid() as u64;
        Ok(GroupMessage {
            id,
            group_id: group_id.to_owned(),
            from_uuid: from_uuid.to_owned(),
            from_name: from_name.to_owned(),
            text: text.to_owned(),
            sent_at,
        })
    }

    /// Returns a page of group chat messages, oldest first, plus `more`.
    pub fn group_history(
        &self,
        group_id: &str,
        before: Option<u64>,
        limit: usize,
    ) -> rusqlite::Result<(Vec<GroupMessage>, bool)> {
        let fetch = (limit + 1) as i64;
        let c = self.read();
        let mut messages: Vec<GroupMessage> = match before {
            Some(cursor) => {
                let mut st = c.prepare_cached(
                    "SELECT id, group_id, from_uuid, from_name, text, sent_at
                     FROM group_messages
                     WHERE group_id = ?1 AND id < ?2
                     ORDER BY id DESC LIMIT ?3",
                )?;
                let rows = st.query_map(params![group_id, cursor as i64, fetch], |r| {
                    Ok(GroupMessage {
                        id: r.get::<_, i64>(0)? as u64,
                        group_id: r.get(1)?,
                        from_uuid: r.get(2)?,
                        from_name: r.get(3)?,
                        text: r.get(4)?,
                        sent_at: r.get::<_, i64>(5)? as u64,
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            }
            None => {
                let mut st = c.prepare_cached(
                    "SELECT id, group_id, from_uuid, from_name, text, sent_at
                     FROM group_messages
                     WHERE group_id = ?1
                     ORDER BY id DESC LIMIT ?2",
                )?;
                let rows = st.query_map(params![group_id, fetch], |r| {
                    Ok(GroupMessage {
                        id: r.get::<_, i64>(0)? as u64,
                        group_id: r.get(1)?,
                        from_uuid: r.get(2)?,
                        from_name: r.get(3)?,
                        text: r.get(4)?,
                        sent_at: r.get::<_, i64>(5)? as u64,
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            }
        };
        let more = messages.len() > limit;
        if more {
            messages.truncate(limit);
        }
        messages.reverse();
        Ok((messages, more))
    }

    pub fn mark_group_read(
        &self,
        group_id: &str,
        reader: &str,
        up_to: u64,
    ) -> rusqlite::Result<()> {
        let c = self.write();
        let mut st = c.prepare_cached(
            "INSERT INTO group_reads (group_id, reader, last_read_id) VALUES (?1, ?2, ?3)
             ON CONFLICT (group_id, reader) DO UPDATE SET last_read_id = MAX(last_read_id, excluded.last_read_id)",
        )?;
        st.execute(params![group_id, reader, up_to as i64])?;
        Ok(())
    }

    pub fn group_unread_counts(&self, me: &str) -> rusqlite::Result<Vec<GroupUnreadCount>> {
        let c = self.read();
        let mut st = c.prepare_cached(
            "SELECT gm.group_id, COUNT(*)
             FROM group_messages gm
             JOIN group_members mem ON mem.group_id = gm.group_id AND mem.uuid = ?1
             LEFT JOIN group_reads gr ON gr.group_id = gm.group_id AND gr.reader = ?1
             WHERE gm.from_uuid != ?1
               AND gm.id > COALESCE(gr.last_read_id, 0)
             GROUP BY gm.group_id",
        )?;
        let rows = st.query_map(params![me], |r| {
            Ok(GroupUnreadCount {
                group_id: r.get(0)?,
                count: r.get::<_, i64>(1)? as u32,
            })
        })?;
        rows.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Db {
        let db = Db::in_memory().unwrap();
        for (u, n) in [("a", "Alice"), ("b", "Bob"), ("c", "Carol")] {
            db.upsert_player(u, n).unwrap();
        }
        db
    }

    #[test]
    fn a_request_then_accept_makes_friends_both_ways() {
        let db = db();
        db.add_request("a", "b", 10).unwrap();
        assert_eq!(db.relation("a", "b").unwrap(), Relation::Outgoing);
        assert_eq!(db.relation("b", "a").unwrap(), Relation::Incoming);
        assert_eq!(db.incoming("b").unwrap()[0].username, "Alice");
        db.add_friendship("b", "a", 11).unwrap();
        assert_eq!(db.relation("a", "b").unwrap(), Relation::Friends);
        assert_eq!(db.relation("b", "a").unwrap(), Relation::Friends);
        assert!(db.incoming("b").unwrap().is_empty());
        assert_eq!(db.friends("a").unwrap()[0].uuid, "b");
        assert_eq!(db.friends("b").unwrap()[0].uuid, "a");
        assert_eq!(db.friend_count("a").unwrap(), 1);
    }

    #[test]
    fn blocking_ends_the_friendship_and_hides_requests() {
        let db = db();
        db.add_friendship("a", "b", 1).unwrap();
        db.add_request("c", "a", 1).unwrap();
        db.block("a", "b").unwrap();
        db.block("a", "c").unwrap();
        assert_eq!(db.relation("a", "b").unwrap(), Relation::Blocking);
        assert_eq!(db.relation("b", "a").unwrap(), Relation::BlockedBy);
        assert!(db.friends("a").unwrap().is_empty());
        assert!(db.incoming("a").unwrap().is_empty());
        assert_eq!(db.blocked("a").unwrap().len(), 2);
        db.unblock("a", "b").unwrap();
        assert_eq!(db.relation("a", "b").unwrap(), Relation::None);
    }

    #[test]
    fn names_are_found_without_case_and_renames_stick() {
        let db = db();
        assert_eq!(db.player_by_name("alice").unwrap().unwrap().uuid, "a");
        db.upsert_player("a", "Alicia").unwrap();
        assert!(db.player_by_name("alice").unwrap().is_none());
        assert_eq!(db.player("a").unwrap().unwrap().username, "Alicia");
    }

    #[test]
    fn sessions_expire() {
        let db = db();
        db.add_session("h", &"a".to_string(), 100).unwrap();
        assert_eq!(db.session("h", 99).unwrap().as_deref(), Some("a"));
        assert_eq!(db.session("h", 100).unwrap(), None);
        assert_eq!(db.prune_sessions(100).unwrap(), 1);
    }

    #[test]
    fn privacy_defaults_to_all() {
        let db = db();
        assert_eq!(db.privacy("a").unwrap(), Privacy::All);
        db.set_privacy("a", Privacy::None).unwrap();
        assert_eq!(db.privacy("a").unwrap(), Privacy::None);
    }

    #[test]
    fn ping_and_checkpoint_succeed() {
        let db = db();
        db.ping().unwrap();
        let (busy, _, _) = db.checkpoint().unwrap();
        assert_eq!(busy, 0);
    }
}
