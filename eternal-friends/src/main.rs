//! `eternal-friends`: serves sign-in and the friends WebSocket over plain
//! HTTP; put Caddy or nginx in front for TLS (`--trust-proxy` then).

use std::path::PathBuf;

use clap::Parser;
use ed25519_dalek::SigningKey;
use eternal_friends::{App, Config, db::Db, now};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "ETERNAL_FRIENDS_LISTEN", default_value = "127.0.0.1:8080")]
    listen: String,
    /// The SQLite database.
    #[arg(long, env = "ETERNAL_FRIENDS_DB", default_value = "eternal-friends.db")]
    db: PathBuf,
    /// The 32-byte Ed25519 key that signs relay tickets; made on first start.
    /// Relays need its public half (printed at start).
    #[arg(long, env = "ETERNAL_FRIENDS_KEY", default_value = "relay-signing.key")]
    key: PathBuf,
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

fn load_or_make_key(path: &PathBuf) -> std::io::Result<SigningKey> {
    if let Ok(bytes) = std::fs::read(path) {
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| std::io::Error::other("the key file must be 32 bytes"))?;
        return Ok(SigningKey::from_bytes(&bytes));
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(SigningKey::from_bytes(&bytes))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "eternal_friends=info".into()),
        )
        .init();
    let args = Args::parse();
    let signing_key = load_or_make_key(&args.key)?;
    tracing::info!(
        "relay ticket public key: {}",
        eternal_friends_proto::sign::hex(signing_key.verifying_key().as_bytes())
    );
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
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("listening on {}", args.listen);
    eternal_friends::serve(listener, app).await
}
