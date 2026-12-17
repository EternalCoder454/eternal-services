#!/usr/bin/env bash
# Idempotent production installer/updater for eternal-friends and eternal-relay
# on an Ubuntu/Debian Linux VPS.
#
# Usage:
#   sudo ./deploy/install-vps.sh
#   sudo ./deploy/install-vps.sh --skip-build   # use existing target/release/* binaries
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script as root (e.g. sudo ./deploy/install-vps.sh)." >&2
  exit 1
fi

SKIP_BUILD=0
for arg in "$@"; do
  case "${arg}" in
    --skip-build) SKIP_BUILD=1 ;;
    -h|--help)
      echo "Usage: sudo $0 [--skip-build]"
      exit 0
      ;;
    *)
      echo "Unknown argument: ${arg}" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BUILD_USER="${SUDO_USER:-root}"

echo "==> Checking prerequisites"
for cmd in sqlite3 systemctl install; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "Missing required command: ${cmd} (install sqlite3 first)" >&2
    exit 1
  fi
done

echo "==> Ensuring system user 'eternal' and directories exist"
if ! id -u eternal >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin eternal
fi
install -d -m 0700 -o eternal -g eternal /var/lib/eternal-friends
install -d -m 0700 -o eternal -g eternal /var/backups/eternal-friends
install -d -m 0750 -o root -g eternal /etc/eternal-services

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  echo "==> Building release binaries (cargo build --release --workspace)"
  if [[ "${BUILD_USER}" != "root" ]]; then
    sudo -u "${BUILD_USER}" -- env PATH="$(eval echo "~${BUILD_USER}")/.cargo/bin:${PATH}" \
      cargo build --release --workspace --manifest-path "${REPO_DIR}/Cargo.toml"
  else
    env PATH="/root/.cargo/bin:${PATH}" \
      cargo build --release --workspace --manifest-path "${REPO_DIR}/Cargo.toml"
  fi
fi

for bin in eternal-friends eternal-relay; do
  src="${REPO_DIR}/target/release/${bin}"
  if [[ ! -x "${src}" ]]; then
    echo "Expected release binary not found at ${src}" >&2
    exit 1
  fi
done

echo "==> Installing binaries to /usr/local/bin/"
install -m 0755 -o root -g root "${REPO_DIR}/target/release/eternal-friends" /usr/local/bin/eternal-friends.new
mv -f /usr/local/bin/eternal-friends.new /usr/local/bin/eternal-friends
install -m 0755 -o root -g root "${REPO_DIR}/target/release/eternal-relay" /usr/local/bin/eternal-relay.new
mv -f /usr/local/bin/eternal-relay.new /usr/local/bin/eternal-relay

echo "==> Installing environment files (preserving existing files)"
if [[ ! -f /etc/eternal-services/friends.env ]]; then
  install -m 0640 -o root -g eternal "${SCRIPT_DIR}/friends.env.example" /etc/eternal-services/friends.env
fi
if [[ ! -f /etc/eternal-services/relay.env ]]; then
  install -m 0640 -o root -g eternal "${SCRIPT_DIR}/relay.env.example" /etc/eternal-services/relay.env
fi

echo "==> Generating/loading Ed25519 signing key and syncing public key into relay.env"
KEY_PATH="/var/lib/eternal-friends/relay-signing.key"
PUB_HEX="$(sudo -u eternal /usr/local/bin/eternal-friends --key "${KEY_PATH}" --print-public-key)"
if [[ ! "${PUB_HEX}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Unexpected public key format: ${PUB_HEX}" >&2
  exit 1
fi
chmod 0600 "${KEY_PATH}"
chown eternal:eternal "${KEY_PATH}"

if grep -q '^ETERNAL_RELAY_TICKET_KEY=' /etc/eternal-services/relay.env; then
  sed -i "s|^ETERNAL_RELAY_TICKET_KEY=.*|ETERNAL_RELAY_TICKET_KEY=${PUB_HEX}|" /etc/eternal-services/relay.env
else
  printf '\nETERNAL_RELAY_TICKET_KEY=%s\n' "${PUB_HEX}" >> /etc/eternal-services/relay.env
fi
chmod 0640 /etc/eternal-services/relay.env
chown root:eternal /etc/eternal-services/relay.env
echo "    Relay ticket public key: ${PUB_HEX}"

echo "==> Installing systemd units"
install -m 0644 "${SCRIPT_DIR}/eternal-friends.service" /etc/systemd/system/eternal-friends.service
install -m 0644 "${SCRIPT_DIR}/eternal-relay.service" /etc/systemd/system/eternal-relay.service
install -m 0644 "${SCRIPT_DIR}/backup-db.service" /etc/systemd/system/backup-db.service
install -m 0644 "${SCRIPT_DIR}/backup-db.timer" /etc/systemd/system/backup-db.timer
systemctl daemon-reload

if [[ -f "${SCRIPT_DIR}/sysctl-eternal.conf" ]]; then
  echo "==> Applying Linux TCP tuning (/etc/sysctl.d/99-eternal-tuning.conf)"
  install -m 0644 "${SCRIPT_DIR}/sysctl-eternal.conf" /etc/sysctl.d/99-eternal-tuning.conf
  sysctl --system >/dev/null
fi

echo "==> Configuring UFW firewall (22, 80, 443, 25600/tcp)"
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp comment 'ssh'
  ufw allow 80/tcp comment 'http / acme'
  ufw allow 443/tcp comment 'https'
  ufw allow 25600/tcp comment 'eternal-relay'
  ufw --force enable
else
  echo "    ufw not installed; configure firewall ports 22, 80, 443, 25600/tcp manually."
fi

echo "==> Configuring Caddy (if native /etc/caddy is installed)"
if [[ -d /etc/caddy ]] && command -v caddy >/dev/null 2>&1; then
  if [[ -f /etc/caddy/Caddyfile ]] && ! grep -q 'friends.eterneon.net' /etc/caddy/Caddyfile; then
    cp /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak-$(date +%F-%H%M%S)"
    printf '\n' >> /etc/caddy/Caddyfile
    cat "${SCRIPT_DIR}/Caddyfile" >> /etc/caddy/Caddyfile
    echo "    Appended friends.eterneon.net block to /etc/caddy/Caddyfile"
  elif [[ ! -f /etc/caddy/Caddyfile ]]; then
    install -m 0644 "${SCRIPT_DIR}/Caddyfile" /etc/caddy/Caddyfile
    echo "    Installed /etc/caddy/Caddyfile"
  else
    echo "    /etc/caddy/Caddyfile already contains friends.eterneon.net; leaving untouched"
  fi
  caddy validate --config /etc/caddy/Caddyfile
  systemctl enable --now caddy
  systemctl reload caddy
else
  echo "    Native Caddy not found at /etc/caddy; if using Docker Caddy, merge deploy/Caddyfile manually (see deploy/VPS_DEPLOY.md)."
fi

echo "==> Enabling and restarting services"
systemctl enable --now eternal-friends.service eternal-relay.service backup-db.timer
systemctl restart eternal-friends.service eternal-relay.service

echo "==> Verifying local health endpoint"
sleep 1
curl -fsS http://127.0.0.1:8080/health
echo

echo "==> Verifying public HTTPS endpoint (https://friends.eterneon.net/health)"
if curl -fsS --max-time 10 https://friends.eterneon.net/health; then
  echo
  echo "Deployment complete and verified."
else
  echo
  echo "Local health passed, but https://friends.eterneon.net/health did not respond yet."
  echo "Verify DNS A/AAAA records for friends.eterneon.net and Caddy routing, then re-run:"
  echo "  curl -fsS https://friends.eterneon.net/health"
fi
