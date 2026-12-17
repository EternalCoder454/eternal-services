# Deploying `eternal-services` to a Linux VPS

Production deployment guide for `eternal-friends` (`friends.eterneon.net`) and
`eternal-relay` (`relay-us-1.eterneon.net`).

## 1. DNS Records

Point both hostnames to your VPS IP before starting Caddy:

- `friends.eterneon.net` -> `A` / `AAAA` record to VPS IP (proxied by Caddy on `80`/`443`)
- `relay-us-1.eterneon.net` -> `A` / `AAAA` record to VPS IP (direct TCP on `25600`)

## 2. Pin `eternal-friends-proto` in `Cargo.toml`

Locally, `Cargo.toml` uses a path dependency to `../Eternal Client/eternal-friends-proto`.
Once `Eternal Client` is pushed to Forgejo, switch `[workspace.dependencies]` in `Cargo.toml`
to a pinned commit revision before cloning/building on the VPS:

```toml
# Public HTTPS (no SSH key needed on the VPS):
eternal-friends-proto = { git = "https://repository.eterneon.net/eterneon/Eternal-Client.git", rev = "<commit>", features = ["sign"] }

# Or over SSH (if building with a Forgejo deploy key):
# eternal-friends-proto = { git = "ssh://git@repository.eterneon.net:2222/eterneon/Eternal-Client.git", rev = "<commit>", features = ["sign"] }
```

## 3. Prerequisites on the VPS (Ubuntu/Debian)

Install `sqlite3`, build tools, and Rust (if building on the VPS), plus Caddy if not already running:

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config sqlite3 curl ufw
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

## 4. Install and Start Services

Run the idempotent installer from the `eternal-services` checkout:

```bash
sudo ./deploy/install-vps.sh
```

What `install-vps.sh` does:
1. Creates the unprivileged `eternal` system user and `/var/lib/eternal-friends` (`0700`), `/var/backups/eternal-friends` (`0700`), and `/etc/eternal-services` (`0750`).
2. Builds `cargo build --release --workspace` and installs `eternal-friends` and `eternal-relay` to `/usr/local/bin/`.
3. Copies `deploy/friends.env.example` and `deploy/relay.env.example` to `/etc/eternal-services/` if not already present.
4. Generates (or reads) `/var/lib/eternal-friends/relay-signing.key` via `eternal-friends --print-public-key` and writes the 64-char hex public key to `ETERNAL_RELAY_TICKET_KEY` in `/etc/eternal-services/relay.env`.
5. Installs and enables `eternal-friends.service`, `eternal-relay.service`, and `backup-db.timer` (daily SQLite `.backup` with 14-day retention).
6. Opens UFW ports `22`, `80`, `443`, and `25600/tcp`.
7. Configures native Caddy if installed at `/etc/caddy/Caddyfile`, then checks `/health`.

### Note: If Caddy Runs in Docker (e.g. alongside Forgejo)

If your VPS already runs Caddy in Docker (such as `/srv/matrix/caddy/Caddyfile`):
1. In `/etc/eternal-services/friends.env`, set `ETERNAL_FRIENDS_LISTEN=0.0.0.0:8080` (or bind to the Docker bridge gateway) and allow Docker to reach port `8080`:
   ```bash
   sudo ufw allow from 172.16.0.0/12 to any port 8080 proto tcp comment 'docker caddy to eternal-friends'
   ```
2. Add `extra_hosts: ["host.docker.internal:host-gateway"]` to Caddy's `compose.yaml` and add this block to your Caddyfile:
   ```caddy
   friends.eterneon.net {
   	encode zstd gzip
   	reverse_proxy host.docker.internal:8080 {
   		header_up X-Forwarded-For {remote_host}
   	}
   }
   ```
3. Recreate/reload Caddy.

## 5. Verification

```bash
# Service status
sudo systemctl status eternal-friends eternal-relay backup-db.timer

# Local + public health check (returns {"ok":true})
curl -fsS http://127.0.0.1:8080/health
curl -fsS https://friends.eterneon.net/health

# Trigger and verify a manual database backup
sudo systemctl start backup-db.service
sudo ls -lh /var/backups/eternal-friends/

# Verify graceful shutdown + WAL checkpoint
sudo systemctl restart eternal-friends
sudo journalctl -u eternal-friends -n 20 --no-pager
```
