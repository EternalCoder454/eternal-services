//! What must survive a restart: players, friendships, requests, blocks and
//! sessions, in SQLite. Presence, invites and rooms live in memory (`hub`).
//!
//! Queries are short and few per message, so one connection behind a mutex is
//! enough; WAL mode keeps writes from blocking reads.

use std::path::Path;
use std::sync::Mutex;

use eternal_friends_proto::{Player, PlayerId, Privacy};
use rusqlite::{Connection, OptionalExtension, params};

pub struct Db {
    conn: Mutex<Connection>,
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
";

fn pair<'a>(x: &'a str, y: &'a str) -> (&'a str, &'a str) {
    if x <= y { (x, y) } else { (y, x) }
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a signed-in player; a name change on Mojang's side updates it.
    pub fn upsert_player(&self, uuid: &str, username: &str) -> rusqlite::Result<()> {
        self.c().execute(
            "INSERT INTO players (uuid, username) VALUES (?1, ?2)
             ON CONFLICT (uuid) DO UPDATE SET username = excluded.username",
            params![uuid, username],
        )?;
        Ok(())
    }

    pub fn player(&self, uuid: &str) -> rusqlite::Result<Option<Player>> {
        self.c()
            .query_row(
                "SELECT uuid, username FROM players WHERE uuid = ?1",
                params![uuid],
                |r| {
                    Ok(Player {
                        uuid: r.get(0)?,
                        username: r.get(1)?,
                    })
                },
            )
            .optional()
    }

    /// Only players who have signed in once can be found.
    pub fn player_by_name(&self, username: &str) -> rusqlite::Result<Option<Player>> {
        self.c()
            .query_row(
                "SELECT uuid, username FROM players WHERE username = ?1 COLLATE NOCASE",
                params![username],
                |r| {
                    Ok(Player {
                        uuid: r.get(0)?,
                        username: r.get(1)?,
                    })
                },
            )
            .optional()
    }

    pub fn privacy(&self, uuid: &str) -> rusqlite::Result<Privacy> {
        let s: Option<String> = self
            .c()
            .query_row(
                "SELECT privacy FROM players WHERE uuid = ?1",
                params![uuid],
                |r| r.get(0),
            )
            .optional()?;
        Ok(s.and_then(|s| Privacy::parse(&s)).unwrap_or(Privacy::All))
    }

    pub fn set_privacy(&self, uuid: &str, privacy: Privacy) -> rusqlite::Result<()> {
        self.c().execute(
            "UPDATE players SET privacy = ?2 WHERE uuid = ?1",
            params![uuid, privacy.as_str()],
        )?;
        Ok(())
    }

    pub fn relation(&self, me: &str, other: &str) -> rusqlite::Result<Relation> {
        let c = self.c();
        let exists = |sql: &str, a: &str, b: &str| -> rusqlite::Result<bool> {
            Ok(c.query_row(sql, params![a, b], |_| Ok(()))
                .optional()?
                .is_some())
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

    fn players(&self, sql: &str, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        let c = self.c();
        let mut st = c.prepare(sql)?;
        let rows = st.query_map(params![uuid], |r| {
            Ok(Player {
                uuid: r.get(0)?,
                username: r.get(1)?,
            })
        })?;
        rows.collect()
    }

    pub fn friends(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(
            "SELECT p.uuid, p.username FROM friendships f
             JOIN players p ON p.uuid = CASE WHEN f.a = ?1 THEN f.b ELSE f.a END
             WHERE f.a = ?1 OR f.b = ?1 ORDER BY p.username COLLATE NOCASE",
            uuid,
        )
    }

    pub fn friend_count(&self, uuid: &str) -> rusqlite::Result<usize> {
        let n: i64 = self.c().query_row(
            "SELECT COUNT(*) FROM friendships WHERE a = ?1 OR b = ?1",
            params![uuid],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    pub fn incoming(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(
            "SELECT p.uuid, p.username FROM requests r JOIN players p ON p.uuid = r.sender
             WHERE r.receiver = ?1 ORDER BY r.created_at",
            uuid,
        )
    }

    pub fn outgoing(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(
            "SELECT p.uuid, p.username FROM requests r JOIN players p ON p.uuid = r.receiver
             WHERE r.sender = ?1 ORDER BY r.created_at",
            uuid,
        )
    }

    pub fn blocked(&self, uuid: &str) -> rusqlite::Result<Vec<Player>> {
        self.players(
            "SELECT p.uuid, p.username FROM blocks b JOIN players p ON p.uuid = b.blocked
             WHERE b.blocker = ?1 ORDER BY p.username COLLATE NOCASE",
            uuid,
        )
    }

    /// Requests sent since `since` (Unix seconds), for the hourly limit.
    pub fn requests_sent_since(&self, uuid: &str, since: u64) -> rusqlite::Result<usize> {
        let n: i64 = self.c().query_row(
            "SELECT COUNT(*) FROM requests WHERE sender = ?1 AND created_at >= ?2",
            params![uuid, since as i64],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    pub fn add_request(&self, from: &str, to: &str, now: u64) -> rusqlite::Result<()> {
        self.c().execute(
            "INSERT OR IGNORE INTO requests (sender, receiver, created_at) VALUES (?1, ?2, ?3)",
            params![from, to, now as i64],
        )?;
        Ok(())
    }

    /// True when a request from `from` to `to` existed.
    pub fn remove_request(&self, from: &str, to: &str) -> rusqlite::Result<bool> {
        Ok(self.c().execute(
            "DELETE FROM requests WHERE sender = ?1 AND receiver = ?2",
            params![from, to],
        )? > 0)
    }

    /// Makes two players friends and drops requests either way.
    pub fn add_friendship(&self, x: &str, y: &str, now: u64) -> rusqlite::Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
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
        Ok(self.c().execute(
            "DELETE FROM friendships WHERE a = ?1 AND b = ?2",
            params![a, b],
        )? > 0)
    }

    /// Blocking also ends a friendship and any request between them.
    pub fn block(&self, blocker: &str, blocked: &str) -> rusqlite::Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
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
        self.c().execute(
            "DELETE FROM blocks WHERE blocker = ?1 AND blocked = ?2",
            params![blocker, blocked],
        )?;
        Ok(())
    }

    pub fn add_session(
        &self,
        token_hash: &str,
        uuid: &PlayerId,
        expires_at: u64,
    ) -> rusqlite::Result<()> {
        self.c().execute(
            "INSERT INTO sessions (token_hash, uuid, expires_at) VALUES (?1, ?2, ?3)",
            params![token_hash, uuid, expires_at as i64],
        )?;
        Ok(())
    }

    /// The session's player, when it exists and hasn't expired.
    pub fn session(&self, token_hash: &str, now: u64) -> rusqlite::Result<Option<PlayerId>> {
        self.c()
            .query_row(
                "SELECT uuid FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
                params![token_hash, now as i64],
                |r| r.get(0),
            )
            .optional()
    }

    /// Sliding expiry: a used session lasts longer.
    pub fn extend_session(&self, token_hash: &str, expires_at: u64) -> rusqlite::Result<()> {
        self.c().execute(
            "UPDATE sessions SET expires_at = MAX(expires_at, ?2) WHERE token_hash = ?1",
            params![token_hash, expires_at as i64],
        )?;
        Ok(())
    }

    pub fn prune_sessions(&self, now: u64) -> rusqlite::Result<usize> {
        self.c().execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            params![now as i64],
        )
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
}
