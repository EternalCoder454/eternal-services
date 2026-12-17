//! Eternal Telemetry: privacy-preserving crash, performance, and hardware
//! receiver for Eternal Client.
//!
//! - `POST /v1/events`: validates JSON (max 300 KiB, `413` above), drops
//!   unknown kinds or schemas other than `1` with `204`, enforces in-memory
//!   per-`install_id` and global rate limits (dropping excess with `204` so
//!   clients never retry forever), and persists to SQLite in WAL mode.
//! - `GET /v1/admin/summary`: bearer-token-protected JSON rollup (7-day crash
//!   counts by signature & version, top 20 crash signatures with a sample
//!   report each, FPS percentiles by GPU vendor & render distance, hardware
//!   OS/GPU/RAM buckets).
//! - `GET /health`: verifies SQLite connectivity and returns `{"ok":true}`.
//! - Privacy: client IPs are never persisted and never logged. Concurrent
//!   per-IP connection limits use only a per-boot randomly salted hash in RAM.

pub mod db;
pub mod limits;
pub mod validate;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderMap, HeaderValue, REFERRER_POLICY,
    WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};

use crate::db::Db;
use crate::limits::{EventRateLimiter, IpConnGuard, RateLimits};
use crate::validate::{MAX_BODY_BYTES, parse_and_validate};

const LISTEN_BACKLOG: i32 = 4096;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// Client peer address abstracted across TCP and Unix domain socket listeners.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub Option<SocketAddr>);

impl PeerAddr {
    fn ip(self) -> IpAddr {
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

#[derive(Clone, Debug)]
pub struct Config {
    /// SHA-256 digest of the admin bearer token; `None` disables `/v1/admin/summary`.
    pub admin_token_hash: Option<[u8; 32]>,
    /// Extract the rightmost client IP from `X-Forwarded-For` for in-memory
    /// concurrent-connection limiting only (never logged or persisted).
    pub trust_proxy: bool,
    pub rate_limits: RateLimits,
    pub max_conns_per_ip: usize,
    pub max_total_conns: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            admin_token_hash: None,
            trust_proxy: false,
            rate_limits: RateLimits::default(),
            max_conns_per_ip: 16,
            max_total_conns: 4_096,
        }
    }
}

impl Config {
    pub fn hash_token(token: &str) -> [u8; 32] {
        Sha256::digest(token.as_bytes()).into()
    }
}

pub struct App {
    pub db: Arc<Db>,
    pub rate_limiter: EventRateLimiter,
    pub ip_guard: Arc<IpConnGuard>,
    pub config: Config,
}

impl App {
    pub fn new(db: Db, config: Config) -> Arc<Self> {
        let rate_limiter = EventRateLimiter::new(config.rate_limits);
        let ip_guard = IpConnGuard::new(config.max_conns_per_ip, config.max_total_conns);
        Arc::new(Self {
            db: Arc::new(db),
            rate_limiter,
            ip_guard,
            config,
        })
    }
}

/// Binds a TCP listener with `SO_REUSEADDR`, `TCP_NODELAY`, and TCP keepalives.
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

fn client_ip_for_memory_guard(headers: &HeaderMap, peer: PeerAddr, trust_proxy: bool) -> IpAddr {
    if trust_proxy
        && let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(ip) = xff
            .rsplit(',')
            .map(str::trim)
            .find_map(|part| part.parse::<IpAddr>().ok())
    {
        return ip;
    }
    peer.ip()
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

async fn health(State(app): State<Arc<App>>) -> impl IntoResponse {
    let db = Arc::clone(&app.db);
    let ok = tokio::task::spawn_blocking(move || db.ping())
        .await
        .ok()
        .and_then(Result::ok)
        .is_some();
    if ok {
        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
    } else {
        tracing::error!("health check failed");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "ok": false })),
        )
    }
}

/// Extractor that reads `ConnectInfo<PeerAddr>` when present (live server)
/// and falls back to `PeerAddr(None)` in unit tests using `tower::ServiceExt::oneshot`.
struct MaybePeerAddr(PeerAddr);

impl<S: Send + Sync> FromRequestParts<S> for MaybePeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<PeerAddr>>()
            .map(|c| c.0)
            .unwrap_or(PeerAddr(None));
        Ok(Self(peer))
    }
}

async fn ingest_event(
    State(app): State<Arc<App>>,
    MaybePeerAddr(peer_addr): MaybePeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Defense-in-depth check in addition to DefaultBodyLimit.
    if body.len() > MAX_BODY_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }

    let ip = client_ip_for_memory_guard(&headers, peer_addr, app.config.trust_proxy);
    let Some(_permit) = app.ip_guard.try_acquire(ip) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };

    let event = match parse_and_validate(&body) {
        Ok(ev) => ev,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err.0 })),
            )
                .into_response();
        }
    };

    let Some(install_uuid) = event.install_uuid() else {
        // Unknown kind or unsupported schema: answer 2xx and drop.
        return StatusCode::NO_CONTENT.into_response();
    };

    let received_at = now();
    if !app
        .rate_limiter
        .allow(install_uuid, event.is_crash(), received_at)
    {
        // Over rate limit: answer 2xx and drop so the client does not retry forever.
        return StatusCode::NO_CONTENT.into_response();
    }

    match app.db.insert_event_async(event, received_at).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!("failed to store telemetry event: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn admin_summary(
    State(app): State<Arc<App>>,
    MaybePeerAddr(peer_addr): MaybePeerAddr,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_for_memory_guard(&headers, peer_addr, app.config.trust_proxy);
    let Some(_permit) = app.ip_guard.try_acquire(ip) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };

    let Some(expected_hash) = app.config.admin_token_hash else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };

    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let Some(token) = provided else {
        return (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
        )
            .into_response();
    };

    let provided_hash = Config::hash_token(token.trim());
    if !constant_time_eq_32(&provided_hash, &expected_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
        )
            .into_response();
    }

    let ts = now();
    if let Some(cached) = app.db.cached_summary_json(ts) {
        return (
            StatusCode::OK,
            [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            cached,
        )
            .into_response();
    }

    let db = Arc::clone(&app.db);
    match tokio::task::spawn_blocking(move || db.admin_summary_json(ts)).await {
        Ok(Ok(bytes)) => (
            StatusCode::OK,
            [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            bytes,
        )
            .into_response(),
        Ok(Err(e)) => {
            tracing::error!("admin summary query failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!("admin summary join error: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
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
        .route("/v1/events", post(ingest_event))
        .route("/v1/admin/summary", get(admin_summary))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
}

fn spawn_maintenance(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut cleanup_tick = tokio::time::interval(CLEANUP_INTERVAL);
        let mut checkpoint_tick = tokio::time::interval(CHECKPOINT_INTERVAL);
        // Run cleanup once at startup after initial tick, checkpoint after first interval.
        checkpoint_tick.tick().await;
        loop {
            tokio::select! {
                _ = cleanup_tick.tick() => {
                    let db = Arc::clone(&app.db);
                    let ts = now();
                    match tokio::task::spawn_blocking(move || db.cleanup(ts)).await {
                        Ok(Ok(stats)) => {
                            let total = stats.crashes_deleted
                                + stats.performance_deleted
                                + stats.hardware_deleted;
                            if total > 0 {
                                tracing::info!(
                                    crashes = stats.crashes_deleted,
                                    performance = stats.performance_deleted,
                                    hardware = stats.hardware_deleted,
                                    "retention cleanup removed expired telemetry rows"
                                );
                            }
                        }
                        Ok(Err(e)) => tracing::warn!("retention cleanup failed: {e}"),
                        Err(e) => tracing::warn!("retention cleanup join error: {e}"),
                    }
                }
                _ = checkpoint_tick.tick() => {
                    let db = Arc::clone(&app.db);
                    match tokio::task::spawn_blocking(move || db.checkpoint_passive()).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => tracing::warn!("periodic WAL checkpoint failed: {e}"),
                        Err(e) => tracing::warn!("periodic WAL checkpoint join error: {e}"),
                    }
                }
            }
        }
    })
}

pub async fn serve_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    app: Arc<App>,
    signal: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let maint = spawn_maintenance(Arc::clone(&app));
    let result = axum::serve(
        listener,
        router(Arc::clone(&app)).into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(async move {
        signal.await;
        tracing::info!("shutdown signal received; closing connections");
    })
    .await;
    maint.abort();
    run_final_checkpoint(&app.db);
    result
}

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
    let result = axum::serve(
        listener,
        router(Arc::clone(&app)).into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(async move {
        signal.await;
        tracing::info!("shutdown signal received; closing connections");
    })
    .await;
    maint.abort();
    run_final_checkpoint(&app.db);
    result
}

fn run_final_checkpoint(db: &Db) {
    match db.checkpoint() {
        Ok((busy, log, checkpointed)) => {
            tracing::info!(busy, log, checkpointed, "SQLite WAL checkpoint complete");
        }
        Err(e) => tracing::error!("SQLite WAL checkpoint failed: {e}"),
    }
}

/// Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// Re-export for convenient use in tests/main.
pub use validate::ValidatedEvent as Event;
