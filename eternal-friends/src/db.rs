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
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use eternal_friends_proto::{Player, PlayerId, Privacy};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

const READER_POOL_SIZE: usize = 4;

pub struct Db {
    writer: Mutex<Connection>,
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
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
    privacy TEXT NOT NULL DEFAULT 'all'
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
";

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
        Ok(Self {
            writer: Mutex::new(writer),
            readers,
            next_reader: AtomicUsize::new(0),
        })
    }

    pub fn in_memory() -> rusqlite::Result<Self> {
        let writer = Connection::open_in_memory()?;
        configure_writer(&writer)?;
        Ok(Self {
            writer: Mutex::new(writer),
            readers: Vec::new(),
            next_reader: AtomicUsize::new(0),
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
    /// Returns `(busy, log_frames, checkpointed_frames)`.
    pub fn checkpoint(&self) -> rusqlite::Result<(i64, i64, i64)> {
        self.write()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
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
