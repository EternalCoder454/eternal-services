//! `eternal-telemetry`: receives opt-in crash, performance, and hardware
//! telemetry from Eternal Client over TCP or a Unix domain socket
//! (`--listen unix:/run/eternal-telemetry/telemetry.sock`).

use std::path::{Path, PathBuf};

use clap::Parser;
use eternal_telemetry::{App, Config, db::Db};
use zeroize::Zeroize;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Address to listen on (`host:port` or `unix:/path/to/telemetry.sock`).
    #[arg(long, env = "ETERNAL_TELEMETRY_LISTEN", default_value = "127.0.0.1:8081")]
    listen: String,
    /// The SQLite database file.
    #[arg(
        long,
        env = "ETERNAL_TELEMETRY_DB",
        default_value = "eternal-telemetry.db"
    )]
    db: PathBuf,
    /// File containing the read-only admin bearer token (mode 0600, never in git).
    #[arg(long, env = "ETERNAL_TELEMETRY_ADMIN_TOKEN_FILE")]
    admin_token_file: Option<PathBuf>,
    /// Optional direct env var fallback for the admin bearer token.
    #[arg(long, env = "ETERNAL_TELEMETRY_ADMIN_TOKEN")]
    admin_token: Option<String>,
    /// Trust `X-Forwarded-For` from the reverse proxy for in-memory per-IP
    /// concurrent connection limiting only (never logged or persisted).
    #[arg(long, env = "ETERNAL_TELEMETRY_TRUST_PROXY")]
    trust_proxy: bool,
}

fn load_admin_token_hash(
    file: Option<&Path>,
    direct: Option<String>,
) -> std::io::Result<Option<[u8; 32]>> {
    if let Some(path) = file {
        let mut raw = std::fs::read_to_string(path)?;
        let trimmed = raw.trim();
        let hash = (!trimmed.is_empty()).then(|| Config::hash_token(trimmed));
        raw.zeroize();
        return Ok(hash);
    }
    if let Some(mut token) = direct {
        let trimmed = token.trim();
        let hash = (!trimmed.is_empty()).then(|| Config::hash_token(trimmed));
        token.zeroize();
        return Ok(hash);
    }
    Ok(None)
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

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "eternal_telemetry=info".into()),
        )
        .init();

    let admin_token_hash =
        load_admin_token_hash(args.admin_token_file.as_deref(), args.admin_token)?;
    if admin_token_hash.is_none() {
        tracing::warn!("no admin token configured: /v1/admin/summary is disabled");
    }

    let db = Db::open(&args.db).map_err(std::io::Error::other)?;
    let app = App::new(
        db,
        Config {
            admin_token_hash,
            trust_proxy: args.trust_proxy,
            ..Config::default()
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
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        tracing::info!("listening on unix:{sock_path}");
        let res =
            eternal_telemetry::serve_unix_with_shutdown(listener, app, shutdown_signal()).await;
        let _ = std::fs::remove_file(path);
        return res;
    }

    let listener = eternal_telemetry::bind_tcp(&args.listen)?;
    tracing::info!("listening on {}", args.listen);
    eternal_telemetry::serve_with_shutdown(listener, app, shutdown_signal()).await
}
