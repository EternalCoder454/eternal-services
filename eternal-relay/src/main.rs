//! `eternal-relay`: listens for hosts and guests of shared worlds. Give it
//! the public key `eternal-friends` prints at start.

use clap::Parser;
use ed25519_dalek::VerifyingKey;
use eternal_relay::{Config, Relay};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "ETERNAL_RELAY_LISTEN", default_value = "0.0.0.0:25600")]
    listen: String,
    /// The friends server's ticket key, as hex.
    #[arg(long, env = "ETERNAL_RELAY_TICKET_KEY")]
    ticket_key: String,
    /// Each room's bandwidth limit, in KiB per second.
    #[arg(long, env = "ETERNAL_RELAY_ROOM_KIB", default_value_t = 4096)]
    room_kib: u64,
    /// Rooms at once.
    #[arg(long, env = "ETERNAL_RELAY_MAX_ROOMS", default_value_t = 1000)]
    max_rooms: usize,
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!("failed to install Ctrl+C handler: {e}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::error!("failed to install SIGTERM handler: {e}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "eternal_relay=info".into()),
        )
        .init();
    let args = Args::parse();
    let key: [u8; 32] = eternal_friends_proto::sign::unhex(args.ticket_key.trim())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| std::io::Error::other("--ticket-key must be 64 hex digits"))?;
    let key = VerifyingKey::from_bytes(&key).map_err(std::io::Error::other)?;
    let mut config = Config::new(key);
    config.room_bytes_per_sec = args.room_kib * 1024;
    config.max_rooms = args.max_rooms;
    let listener = eternal_relay::bind_tcp(&args.listen)?;
    tracing::info!("listening on {}", args.listen);
    Relay::new(config)
        .serve_with_shutdown(listener, shutdown_signal())
        .await
}
