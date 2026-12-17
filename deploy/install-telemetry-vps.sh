#!/usr/bin/env bash
# Idempotent deployment script for eternal-telemetry on a Linux VPS.
# Mirrors deploy/install-vps.sh without touching eternal-friends or eternal-relay.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root (sudo $0)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_SRC="${ETERNAL_TELEMETRY_BIN:-${REPO_DIR}/target/release/eternal-telemetry}"

if ! id -u eternal >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin eternal
fi

install -d -o eternal -g eternal -m 0700 /var/lib/eternal-telemetry
install -d -o root -g eternal -m 0750 /etc/eternal-services

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "Building eternal-telemetry release binary..."
  (cd "${REPO_DIR}" && cargo build --release -p eternal-telemetry)
fi

install -o root -g root -m 0755 "${BIN_SRC}" /usr/local/bin/eternal-telemetry.new
mv -f /usr/local/bin/eternal-telemetry.new /usr/local/bin/eternal-telemetry

if [[ ! -f /etc/eternal-services/telemetry-admin.token ]]; then
  umask 0177
  openssl rand -hex 32 > /etc/eternal-services/telemetry-admin.token
  chown root:eternal /etc/eternal-services/telemetry-admin.token
  chmod 0640 /etc/eternal-services/telemetry-admin.token
  echo "Generated admin token at /etc/eternal-services/telemetry-admin.token"
fi

if [[ ! -f /etc/eternal-services/telemetry.env ]]; then
  install -o root -g eternal -m 0640 "${SCRIPT_DIR}/telemetry.env.example" /etc/eternal-services/telemetry.env
fi

install -o root -g root -m 0644 "${SCRIPT_DIR}/eternal-telemetry.service" /etc/systemd/system/eternal-telemetry.service
systemctl daemon-reload
systemctl enable --now eternal-telemetry.service
systemctl restart eternal-telemetry.service

echo "eternal-telemetry is $(systemctl is-active eternal-telemetry.service)"
echo "Admin token file: /etc/eternal-services/telemetry-admin.token"
