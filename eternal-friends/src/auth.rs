//! Sign-in through Mojang's `hasJoined`, with sharded rate limiting and
//! a bounded in-memory session cache.
//!
//! 1. `POST /v1/auth/challenge {uuid, username}` returns a random
//!    `server_id`, kept 60 seconds.
//! 2. The client joins Mojang's session server with that `server_id` (its
//!    access token goes to Mojang only).
//! 3. `POST /v1/auth/verify {username, server_id}`: this server asks Mojang's
//!    `hasJoined`, and when the profile matches the challenge it returns a
//!    session token for the WebSocket. Only the token's SHA-256 is stored.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use eternal_friends_proto::{
    CHALLENGE_TTL_SECS, ChallengeRequest, ChallengeResponse, PlayerId, SESSION_TTL_SECS,
    VerifyRequest, VerifyResponse, hyphenate_uuid,
};
use sha2::{Digest, Sha256};

use crate::rate_limit::RateLimiter;
use crate::{App, PeerAddr, now, random_hex};

/// Challenges per address per minute; a sign-in needs one.
pub const CHALLENGES_PER_MINUTE: usize = 10;
/// Verify attempts per address per minute.
pub const VERIFIES_PER_MINUTE: usize = 20;
/// WebSocket upgrade attempts per address per minute.
pub const WS_CONNECTS_PER_MINUTE: usize = 60;
/// Challenges waiting at once, so memory can't be filled.
const MAX_PENDING: usize = 100_000;
/// Maximum cached sessions across 16 shards (~6 MiB worst case).
const MAX_CACHED_SESSIONS: usize = 100_000;
const SESSION_SHARDS: usize = 16;

struct Challenge {
    uuid: PlayerId,
    username: String,
    expires_at: u64,
}

type SessionMap = HashMap<[u8; 32], (PlayerId, u64)>;

/// Bounded 16-shard in-memory cache of SHA-256(token) -> (uuid, expires_at).
/// Eliminates SQLite reads and hex allocations on hot WebSocket reconnects.
struct SessionCache {
    max_per_shard: usize,
    hasher: RandomState,
    shards: [RwLock<SessionMap>; SESSION_SHARDS],
}

impl SessionCache {
    fn new(max_entries: usize) -> Self {
        Self {
            max_per_shard: (max_entries / SESSION_SHARDS).max(1),
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
        }
    }

    fn shard_idx(&self, key: &[u8; 32]) -> usize {
        (self.hasher.hash_one(key) as usize) & (SESSION_SHARDS - 1)
    }

    fn get(&self, key: &[u8; 32], now: u64) -> Option<(PlayerId, u64)> {
        let shard = self.shards[self.shard_idx(key)]
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let (uuid, exp) = shard.get(key)?;
        (*exp > now).then(|| (uuid.clone(), *exp))
    }

    fn insert(&self, key: [u8; 32], uuid: PlayerId, expires_at: u64, now: u64) {
        let mut shard = self.shards[self.shard_idx(&key)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if shard.len() >= self.max_per_shard {
            shard.retain(|_, (_, exp)| *exp > now);
            if shard.len() >= self.max_per_shard {
                // Evict one arbitrary entry to stay strictly bounded.
                if let Some(k) = shard.keys().next().copied() {
                    shard.remove(&k);
                }
            }
        }
        shard.insert(key, (uuid, expires_at));
    }
}

pub struct Auth {
    pending: Mutex<HashMap<String, Challenge>>,
    challenge_limiter: RateLimiter<IpAddr>,
    verify_limiter: RateLimiter<IpAddr>,
    ws_limiter: RateLimiter<IpAddr>,
    sessions: SessionCache,
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            challenge_limiter: RateLimiter::new(CHALLENGES_PER_MINUTE, 60, MAX_PENDING),
            verify_limiter: RateLimiter::new(VERIFIES_PER_MINUTE, 60, MAX_PENDING),
            ws_limiter: RateLimiter::new(WS_CONNECTS_PER_MINUTE, 60, MAX_PENDING),
            sessions: SessionCache::new(MAX_CACHED_SESSIONS),
        }
    }
}

impl Auth {
    /// Enforces per-IP WebSocket upgrade rate limiting.
    pub fn check_ws_rate(&self, ip: IpAddr, now: u64) -> bool {
        self.ws_limiter.check(ip, now)
    }
}

pub fn hash_token_bytes(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn hash_token(token: &str) -> String {
    eternal_friends_proto::sign::hex(&hash_token_bytes(token))
}

/// The client's address: the socket's, or behind a trusted proxy the first
/// valid IP in `X-Forwarded-For`.
pub fn client_ip(app: &App, headers: &HeaderMap, peer: PeerAddr) -> IpAddr {
    if app.config.trust_proxy
        && let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse().ok())
    {
        return ip;
    }
    peer.ip()
}

/// The signed-in player for `Authorization: Bearer <token>`. Hits the sharded
/// in-memory session cache first and only extends SQLite expiry past half TTL.
pub fn session_player(app: &App, headers: &HeaderMap) -> Option<PlayerId> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?
        .trim();
    if token.is_empty() || token.len() > 256 {
        return None;
    }
    let digest = hash_token_bytes(token);
    let t = now();
    if let Some((uuid, expires_at)) = app.auth.sessions.get(&digest, t) {
        if expires_at < t + SESSION_TTL_SECS / 2 {
            let new_exp = t + SESSION_TTL_SECS;
            let hash = eternal_friends_proto::sign::hex(&digest);
            let _ = app.db.extend_session(&hash, new_exp);
            app.auth.sessions.insert(digest, uuid.clone(), new_exp, t);
        }
        return Some(uuid);
    }

    let hash = eternal_friends_proto::sign::hex(&digest);
    let (uuid, mut expires_at) = app.db.session_with_expiry(&hash, t).ok()??;
    if expires_at < t + SESSION_TTL_SECS / 2 {
        expires_at = t + SESSION_TTL_SECS;
        let _ = app.db.extend_session(&hash, expires_at);
    }
    app.auth
        .sessions
        .insert(digest, uuid.clone(), expires_at, t);
    Some(uuid)
}

fn bad(status: StatusCode, msg: &'static str) -> (StatusCode, &'static str) {
    (status, msg)
}

fn valid_name(name: &str) -> bool {
    (1..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn valid_hex_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub async fn challenge(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<PeerAddr>,
    headers: HeaderMap,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, (StatusCode, &'static str)> {
    let uuid = hyphenate_uuid(&req.uuid);
    if uuid.len() != 36
        || !valid_name(&req.username)
        || !uuid
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
    {
        return Err(bad(StatusCode::BAD_REQUEST, "bad uuid or username"));
    }
    let t = now();
    let ip = client_ip(&app, &headers, peer);
    if !app.auth.challenge_limiter.check(ip, t) {
        return Err(bad(StatusCode::TOO_MANY_REQUESTS, "too many sign-ins"));
    }
    let server_id = random_hex(16);
    let mut pending = app.auth.pending.lock().unwrap_or_else(|e| e.into_inner());
    if pending.len() >= MAX_PENDING {
        pending.retain(|_, c| c.expires_at > t);
        if pending.len() >= MAX_PENDING {
            return Err(bad(StatusCode::SERVICE_UNAVAILABLE, "busy"));
        }
    }
    pending.insert(
        server_id.clone(),
        Challenge {
            uuid: uuid.clone(),
            username: req.username,
            expires_at: t + CHALLENGE_TTL_SECS,
        },
    );
    tracing::debug!(%uuid, %ip, "issued auth challenge");
    Ok(Json(ChallengeResponse { server_id }))
}

pub async fn verify(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<PeerAddr>,
    headers: HeaderMap,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, (StatusCode, &'static str)> {
    let t = now();
    let ip = client_ip(&app, &headers, peer);
    if !app.auth.verify_limiter.check(ip, t) {
        return Err(bad(
            StatusCode::TOO_MANY_REQUESTS,
            "too many verify attempts",
        ));
    }
    if !valid_name(&req.username) || !valid_hex_id(&req.server_id) {
        return Err(bad(
            StatusCode::UNAUTHORIZED,
            "unknown or expired challenge",
        ));
    }
    // One try per challenge.
    let challenge = app
        .auth
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&req.server_id)
        .filter(|c| c.expires_at > t)
        .ok_or(bad(
            StatusCode::UNAUTHORIZED,
            "unknown or expired challenge",
        ))?;
    if !challenge.username.eq_ignore_ascii_case(&req.username) {
        return Err(bad(StatusCode::UNAUTHORIZED, "not this challenge's player"));
    }
    let profile = match app
        .mojang
        .has_joined(&challenge.username, &req.server_id)
        .await
    {
        Ok(Some(p)) => p,
        Ok(None) => return Err(bad(StatusCode::UNAUTHORIZED, "Mojang has no such join")),
        Err(e) => {
            tracing::warn!("hasJoined failed: {e}");
            return Err(bad(
                StatusCode::BAD_GATEWAY,
                "Mojang's session server failed",
            ));
        }
    };
    let uuid = hyphenate_uuid(&profile.id);
    if uuid != challenge.uuid {
        return Err(bad(StatusCode::UNAUTHORIZED, "profile mismatch"));
    }
    let internal = |e: rusqlite::Error| {
        tracing::error!("database: {e}");
        bad(StatusCode::INTERNAL_SERVER_ERROR, "database")
    };
    app.db
        .upsert_player(&uuid, &profile.name)
        .map_err(internal)?;
    let token = random_hex(32);
    let expires_at = now() + SESSION_TTL_SECS;
    let digest = hash_token_bytes(&token);
    let hash = eternal_friends_proto::sign::hex(&digest);
    app.db.add_session(&hash, &uuid, expires_at).map_err(internal)?;
    app.auth
        .sessions
        .insert(digest, uuid.clone(), expires_at, t);
    tracing::info!(%uuid, "signed in");
    Ok(Json(VerifyResponse {
        token,
        uuid,
        expires_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use crate::db::Db;
    use ed25519_dalek::SigningKey;

    fn test_app(trust_proxy: bool) -> Arc<App> {
        App::new(
            Db::in_memory().unwrap(),
            Config {
                session_server: "http://127.0.0.1:1".into(),
                signing_key: SigningKey::from_bytes(&[1; 32]),
                relays: Vec::new(),
                trust_proxy,
            },
        )
    }

    #[test]
    fn client_ip_respects_trust_proxy_setting() {
        let peer = PeerAddr(Some("127.0.0.1:45678".parse().unwrap()));
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.42, 10.0.0.1".parse().unwrap(),
        );

        let untrusted = test_app(false);
        assert_eq!(
            client_ip(&untrusted, &headers, peer),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );

        let trusted = test_app(true);
        assert_eq!(
            client_ip(&trusted, &headers, peer),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn session_cache_serves_hits_and_expires_old_entries() {
        let cache = SessionCache::new(32);
        let key = hash_token_bytes("secret-tok");
        cache.insert(key, "u1".into(), 200, 100);
        assert_eq!(cache.get(&key, 150), Some(("u1".into(), 200)));
        assert_eq!(cache.get(&key, 200), None);
    }
}
