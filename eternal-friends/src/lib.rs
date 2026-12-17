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
pub mod rate_limit;
pub mod ws;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::http::header::{
    CACHE_CONTROL, HeaderValue, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};

/// Maximum JSON request body size accepted by HTTP endpoints (4 KiB).
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024;
/// TCP listen backlog for absorbing mass reconnect bursts without SYN drops.
const LISTEN_BACKLOG: i32 = 8192;
/// Background session prune & passive WAL checkpoint cadence.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// Client peer address abstracted across TCP and Unix domain socket listeners.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub Option<SocketAddr>);

impl PeerAddr {
    pub fn ip(self) -> IpAddr {
        self.0
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }
}

impl Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>> for PeerAddr {
    fn connect_info(stream: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Self(Some(*stream.remote_addr()))
    }
}

#[cfg(unix)]
impl Connected<axum::serve::IncomingStream<'_, tokio::net::UnixListener>> for PeerAddr {
    fn connect_info(_stream: axum::serve::IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        Self(None)
    }
}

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

/// Binds a TCP listener with high backlog (`8192`), `SO_REUSEADDR`, `TCP_NODELAY`,
/// and TCP keepalives tuned for long-lived WebSocket connections.
pub fn bind_tcp(addr: &str) -> std::io::Result<tokio::net::TcpListener> {
    let sock_addr: SocketAddr = addr.parse().map_err(std::io::Error::other)?;
    let domain = match sock_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_tcp_nodelay(true)?;
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = socket.set_tcp_keepalive(&keepalive);
    socket.set_nonblocking(true)?;
    socket.bind(&sock_addr.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    tokio::net::TcpListener::from_std(socket.into())
}

async fn health(State(app): State<Arc<App>>) -> impl IntoResponse {
    match app.db.ping() {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))),
        Err(e) => {
            tracing::error!("health check failed: {e}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "ok": false })),
            )
        }
    }
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/auth/challenge", post(auth::challenge))
        .route("/v1/auth/verify", post(auth::verify))
        .route("/v1/ws", get(hub::ws))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
}

fn spawn_maintenance(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut maint_tick = tokio::time::interval(MAINTENANCE_INTERVAL);
        maint_tick.tick().await;
        let mut hb_tick = tokio::time::interval(hub::HEARTBEAT_STEP);
        hb_tick.tick().await;
        let mut slot = 0usize;
        loop {
            tokio::select! {
                _ = hb_tick.tick() => {
                    app.hub.tick_heartbeat(slot);
                    slot = (slot + 1) & (hub::HEARTBEAT_SLOTS - 1);
                }
                _ = maint_tick.tick() => {
                    match app.db.prune_sessions(now()) {
                        Ok(n) if n > 0 => tracing::info!("pruned {n} expired sessions"),
                        Ok(_) => {}
                        Err(e) => tracing::warn!("periodic session prune failed: {e}"),
                    }
                    if let Err(e) = app.db.checkpoint_passive() {
                        tracing::warn!("periodic WAL checkpoint failed: {e}");
                    }
                }
            }
        }
    })
}

/// Serves until the listener fails.
pub async fn serve(listener: tokio::net::TcpListener, app: Arc<App>) -> std::io::Result<()> {
    serve_with_shutdown(listener, app, std::future::pending()).await
}

/// Serves over TCP until `signal` resolves, closes active connections cleanly,
/// and checkpoints the SQLite WAL before returning.
pub async fn serve_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    app: Arc<App>,
    signal: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let maint = spawn_maintenance(Arc::clone(&app));
    let shutdown_app = Arc::clone(&app);
    let result = axum::serve(
        listener,
        router(Arc::clone(&app)).into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(async move {
        signal.await;
        tracing::info!("shutdown signal received; closing connections");
        shutdown_app.hub.shutdown();
    })
    .await;
    maint.abort();

    match app.db.checkpoint() {
        Ok((busy, log, checkpointed)) => {
            tracing::info!(busy, log, checkpointed, "SQLite WAL checkpoint complete");
        }
        Err(e) => tracing::error!("SQLite WAL checkpoint failed: {e}"),
    }

    result
}

/// Serves over a Unix domain socket until `signal` resolves (zero ephemeral
/// ports when placed behind a local Caddy/nginx reverse proxy).
#[cfg(unix)]
pub async fn serve_unix_with_shutdown<F>(
    listener: tokio::net::UnixListener,
    app: Arc<App>,
    signal: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let maint = spawn_maintenance(Arc::clone(&app));
    let shutdown_app = Arc::clone(&app);
    let result = axum::serve(
        listener,
        router(Arc::clone(&app)).into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(async move {
        signal.await;
        tracing::info!("shutdown signal received; closing connections");
        shutdown_app.hub.shutdown();
    })
    .await;
    maint.abort();

    match app.db.checkpoint() {
        Ok((busy, log, checkpointed)) => {
            tracing::info!(busy, log, checkpointed, "SQLite WAL checkpoint complete");
        }
        Err(e) => tracing::error!("SQLite WAL checkpoint failed: {e}"),
    }

    result
}

/// Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Unix milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `n` random bytes as lowercase hex.
pub fn random_hex(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).expect("the OS random source");
    eternal_friends_proto::sign::hex(&bytes)
}
