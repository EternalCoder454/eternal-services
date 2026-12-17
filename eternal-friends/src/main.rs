//! `eternal-friends`: serves sign-in and the friends WebSocket over TCP or a
//! Unix domain socket (`--listen unix:/run/eternal-friends/friends.sock`); put
//! Caddy or nginx in front for TLS (`--trust-proxy` then).

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Parser;
use ed25519_dalek::SigningKey;
use eternal_friends::{App, Config, db::Db, now};
use zeroize::Zeroize;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Address to listen on (`host:port` or `unix:/path/to/friends.sock`).
    #[arg(long, env = "ETERNAL_FRIENDS_LISTEN", default_value = "127.0.0.1:8080")]
    listen: String,
    /// The SQLite database.
    #[arg(long, env = "ETERNAL_FRIENDS_DB", default_value = "eternal-friends.db")]
    db: PathBuf,
    /// The 32-byte Ed25519 key that signs relay tickets; made on first start.
    /// Relays need its public half (printed at start).
    #[arg(long, env = "ETERNAL_FRIENDS_KEY", default_value = "relay-signing.key")]
    key: PathBuf,
    /// Load or generate `--key`, print the 64-char hex public key, and exit.
    #[arg(long)]
    print_public_key: bool,
    /// A relay's public `host:port`; repeat for more.
    #[arg(long = "relay", env = "ETERNAL_FRIENDS_RELAYS", value_delimiter = ',')]
    relays: Vec<String>,
    /// Mojang's session server, or a stand-in for tests.
    #[arg(
        long,
        env = "ETERNAL_FRIENDS_SESSION_SERVER",
        default_value = "https://sessionserver.mojang.com"
    )]
    session_server: String,
    /// Read the client's address from `X-Forwarded-For`.
    #[arg(long, env = "ETERNAL_FRIENDS_TRUST_PROXY")]
    trust_proxy: bool,
}

fn load_or_make_key(path: &Path) -> std::io::Result<SigningKey> {
    if let Ok(mut raw) = std::fs::read(path) {
        let mut bytes: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| std::io::Error::other("the key file must be 32 bytes"))?;
        raw.zeroize();
        let key = SigningKey::from_bytes(&bytes);
        bytes.zeroize();
        return Ok(key);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    let key = SigningKey::from_bytes(&bytes);
    bytes.zeroize();
    Ok(key)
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
    let args = Args::parse();
    let signing_key = load_or_make_key(&args.key)?;
    let public_key_hex = eternal_friends_proto::sign::hex(signing_key.verifying_key().as_bytes());
    if args.print_public_key {
        println!("{public_key_hex}");
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "eternal_friends=info".into()),
        )
        .init();
    tracing::info!("relay ticket public key: {public_key_hex}");
    let db = Db::open(&args.db).map_err(std::io::Error::other)?;
    let pruned = db.prune_sessions(now()).map_err(std::io::Error::other)?;
    tracing::info!("{pruned} expired sessions removed");
    if args.relays.is_empty() {
        tracing::warn!("no --relay given: world sharing is off");
    }
    let app = App::new(
        db,
        Config {
            session_server: args.session_server,
            signing_key,
            relays: args.relays,
            trust_proxy: args.trust_proxy,
        },
    );

    #[cfg(unix)]
    if let Some(sock_path) = args.listen.strip_prefix("unix:") {
        use std::os::unix::fs::PermissionsExt;
        let path = Path::new(sock_path);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(path);
        let listener = tokio::net::UnixListener::bind(path)?;
        // 0660 lets the owner (`eternal`) and group (or root in Caddy) connect,
        // while keeping unprivileged local users out.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        tracing::info!("listening on unix:{sock_path}");
        let res = eternal_friends::serve_unix_with_shutdown(listener, app, shutdown_signal()).await;
        let _ = std::fs::remove_file(path);
        return res;
    }

    let listener = eternal_friends::bind_tcp(&args.listen)?;
    tracing::info!("listening on {}", args.listen);
    eternal_friends::serve_with_shutdown(listener, app, shutdown_signal()).await
}
