//! Eternal Friends: the server behind the client's Friends screen.
//!
//! - Sign-in (`auth`): the client asks for a challenge, joins Mojang's session
//!   server with it as the `serverId`, and this server checks Mojang's
//!   `hasJoined`. The player's Microsoft token never comes here. A session
//!   token (only its SHA-256 is stored) opens the WebSocket.
//! - Friends, requests and blocks are in SQLite (`db`); who is online, what
//!   they're doing, invites and shared worlds are in memory (`hub`).
//! - Privacy is enforced here: a friend is never sent what the player hides.
//! - A shared world gets a relay from `--relay` and an Ed25519-signed ticket
//!   the relay checks on its own.
//!
//! The wire types are `eternal-friends-proto`, shared with the client.

pub mod auth;
pub mod db;
pub mod hub;
pub mod mojang;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post};
use ed25519_dalek::SigningKey;

pub struct Config {
    /// Mojang's session server, or a test's stand-in.
    pub session_server: String,
    pub signing_key: SigningKey,
    /// Relay addresses (`host:port`) handed to shared worlds in turn.
    pub relays: Vec<String>,
    /// Take the client's address from `X-Forwarded-For` (behind a proxy).
    pub trust_proxy: bool,
}

pub struct App {
    pub db: db::Db,
    pub auth: auth::Auth,
    pub hub: hub::Hub,
    pub mojang: mojang::Mojang,
    pub config: Config,
}

impl App {
    pub fn new(db: db::Db, config: Config) -> Arc<Self> {
        Arc::new(Self {
            db,
            auth: auth::Auth::default(),
            hub: hub::Hub::default(),
            mojang: mojang::Mojang::new(&config.session_server),
            config,
        })
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/auth/challenge", post(auth::challenge))
        .route("/v1/auth/verify", post(auth::verify))
        .route("/v1/ws", get(hub::ws))
        .route("/health", get(|| async { "ok" }))
        .with_state(app)
}

/// Serves until the listener fails.
pub async fn serve(listener: tokio::net::TcpListener, app: Arc<App>) -> std::io::Result<()> {
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

/// Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `n` random bytes as lowercase hex.
pub fn random_hex(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).expect("the OS random source");
    eternal_friends_proto::sign::hex(&bytes)
}
