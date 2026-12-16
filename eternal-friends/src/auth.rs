//! Sign-in through Mojang's `hasJoined`.
//!
//! 1. `POST /v1/auth/challenge {uuid, username}` returns a random
//!    `server_id`, kept 60 seconds.
//! 2. The client joins Mojang's session server with that `server_id` (its
//!    access token goes to Mojang only).
//! 3. `POST /v1/auth/verify {username, server_id}`: this server asks Mojang's
//!    `hasJoined`, and when the profile matches the challenge it returns a
//!    session token for the WebSocket. Only the token's SHA-256 is stored.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use eternal_friends_proto::{
    CHALLENGE_TTL_SECS, ChallengeRequest, ChallengeResponse, PlayerId, SESSION_TTL_SECS,
    VerifyRequest, VerifyResponse, hyphenate_uuid,
};
use sha2::{Digest, Sha256};

use crate::{App, now, random_hex};

/// Challenges per address per minute; a sign-in needs one.
const CHALLENGES_PER_MINUTE: usize = 10;
/// Challenges waiting at once, so memory can't be filled.
const MAX_PENDING: usize = 100_000;

struct Challenge {
    uuid: PlayerId,
    username: String,
    expires_at: u64,
}

#[derive(Default)]
pub struct Auth {
    pending: Mutex<HashMap<String, Challenge>>,
    recent: Mutex<HashMap<IpAddr, Vec<u64>>>,
}

pub fn hash_token(token: &str) -> String {
    eternal_friends_proto::sign::hex(&Sha256::digest(token.as_bytes()))
}

/// The client's address: the socket's, or behind a proxy the first
/// `X-Forwarded-For` entry.
pub fn client_ip(app: &App, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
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

/// The signed-in player for `Authorization: Bearer <token>`. A used session
/// lasts another 14 days.
pub fn session_player(app: &App, headers: &HeaderMap) -> Option<PlayerId> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?
        .trim();
    let hash = hash_token(token);
    let t = now();
    let uuid = app.db.session(&hash, t).ok()??;
    let _ = app.db.extend_session(&hash, t + SESSION_TTL_SECS);
    Some(uuid)
}

fn bad(status: StatusCode, msg: &'static str) -> (StatusCode, &'static str) {
    (status, msg)
}

fn valid_name(name: &str) -> bool {
    (1..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub async fn challenge(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, (StatusCode, &'static str)> {
    let uuid = hyphenate_uuid(&req.uuid);
    if uuid.len() != 36 || !valid_name(&req.username) {
        return Err(bad(StatusCode::BAD_REQUEST, "bad uuid or username"));
    }
    let t = now();
    {
        let ip = client_ip(&app, &headers, peer);
        let mut recent = app.auth.recent.lock().unwrap_or_else(|e| e.into_inner());
        if recent.len() > MAX_PENDING {
            recent.retain(|_, v| v.iter().any(|&s| s + 60 > t));
        }
        let times = recent.entry(ip).or_default();
        times.retain(|&s| s + 60 > t);
        if times.len() >= CHALLENGES_PER_MINUTE {
            return Err(bad(StatusCode::TOO_MANY_REQUESTS, "too many sign-ins"));
        }
        times.push(t);
    }
    let server_id = random_hex(16);
    let mut pending = app.auth.pending.lock().unwrap_or_else(|e| e.into_inner());
    pending.retain(|_, c| c.expires_at > t);
    if pending.len() >= MAX_PENDING {
        return Err(bad(StatusCode::SERVICE_UNAVAILABLE, "busy"));
    }
    pending.insert(
        server_id.clone(),
        Challenge {
            uuid,
            username: req.username,
            expires_at: t + CHALLENGE_TTL_SECS,
        },
    );
    Ok(Json(ChallengeResponse { server_id }))
}

pub async fn verify(
    State(app): State<Arc<App>>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, (StatusCode, &'static str)> {
    // One try per challenge.
    let challenge = app
        .auth
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&req.server_id)
        .filter(|c| c.expires_at > now())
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
    app.db
        .add_session(&hash_token(&token), &uuid, expires_at)
        .map_err(internal)?;
    tracing::info!(%uuid, "signed in");
    Ok(Json(VerifyResponse {
        token,
        uuid,
        expires_at,
    }))
}
