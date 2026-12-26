#!/usr/bin/env bash
# ==============================================================================
# misslsf Debian WireGuard Node Agent — Install / Upgrade Script
# ------------------------------------------------------------------------------
# Compatible with existing Debian VPN VMs without attached GCP Service Accounts.
# Installs:
#   - Low-privilege system user `misslsf-agent`
#   - Restricted privileged helper `/usr/local/bin/misslsf-wg-helper` (4 allowlisted commands)
#   - Narrow sudoers rule `/etc/sudoers.d/misslsf-agent`
#   - Main daemon `/usr/local/bin/misslsf-agent` + boot fail-closed systemd unit
# Does NOT open any inbound firewall port and starts in non-destructive observe_only mode.
# ==============================================================================
set -euo pipefail

ENDPOINT=""
BOOTSTRAP_TOKEN=""
IFACE=""
BIN_DIR="${MISSLSF_BIN_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --endpoint) ENDPOINT="$2"; shift 2 ;;
    --bootstrap-token) BOOTSTRAP_TOKEN="$2"; shift 2 ;;
    --iface) IFACE="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${IFACE}" ]]; then
  # Upgrades keep the registered interface.
  CONFIG=/var/lib/misslsf-agent/config.json
  if [[ -f "${CONFIG}" ]]; then
    IFACE="$(sed -n 's/.*"interfaceName"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${CONFIG}" | head -n 1)"
  fi
  IFACE="${IFACE:-wg0}"
fi
[[ "${IFACE}" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || { echo "Invalid interface name." >&2; exit 2; }
if [[ -n "${ENDPOINT}" && ! "${ENDPOINT}" =~ ^https://[A-Za-z0-9._:/-]+$ ]]; then echo "Invalid HTTPS endpoint." >&2; exit 2; fi
if [[ -n "${BOOTSTRAP_TOKEN}" && ! "${BOOTSTRAP_TOKEN}" =~ ^[A-Za-z0-9._=-]+$ ]]; then echo "Invalid bootstrap token." >&2; exit 2; fi
[[ "$(id -u)" -eq 0 ]] || { echo "Please run as root (sudo)." >&2; exit 1; }
command -v wg >/dev/null 2>&1 || { echo "WireGuard 'wg' binary not found." >&2; exit 1; }

if [[ ! -f "${BIN_DIR}/misslsf-agent" || ! -f "${BIN_DIR}/misslsf-wg-helper" ]]; then
  echo "[misslsf-agent] Building binaries from source..."
  REPO_ROOT="$(cd "${BIN_DIR}/../.." && pwd)"
  (cd "${REPO_ROOT}/node-agent" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${BIN_DIR}/misslsf-agent" ./cmd/misslsf-agent)
  (cd "${REPO_ROOT}/node-agent" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${BIN_DIR}/misslsf-wg-helper" ./cmd/misslsf-wg-helper)
fi

if ! id -u misslsf-agent >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin misslsf-agent
fi

install -d -m 0700 -o misslsf-agent -g misslsf-agent /var/lib/misslsf-agent
# Root-owned interface lock and backups: the agent user can replace neither.
install -d -m 0755 -o root -g root /etc/misslsf-agent
printf '%s\n' "${IFACE}" >/etc/misslsf-agent/interface
chmod 0644 /etc/misslsf-agent/interface
install -d -m 0700 -o root -g root /etc/wireguard/misslsf-backups
install -m 0755 -o root -g root "${BIN_DIR}/misslsf-agent" /usr/local/bin/misslsf-agent
install -m 0755 -o root -g root "${BIN_DIR}/misslsf-wg-helper" /usr/local/bin/misslsf-wg-helper

# Strict sudoers rule: allow misslsf-agent ONLY to invoke misslsf-wg-helper (no arbitrary shell)
cat >/etc/sudoers.d/misslsf-agent <<EOF
misslsf-agent ALL=(root) NOPASSWD: /usr/local/bin/misslsf-wg-helper dump --iface ${IFACE}
misslsf-agent ALL=(root) NOPASSWD: /usr/local/bin/misslsf-wg-helper set-peer --iface ${IFACE} --pubkey *
misslsf-agent ALL=(root) NOPASSWD: /usr/local/bin/misslsf-wg-helper remove-peer --iface ${IFACE} --pubkey *
misslsf-agent ALL=(root) NOPASSWD: /usr/local/bin/misslsf-wg-helper sync-config --iface ${IFACE} --revision *
EOF
chmod 0440 /etc/sudoers.d/misslsf-agent
visudo -cf /etc/sudoers.d/misslsf-agent >/dev/null

# Register only on fresh install (skip when upgrading with existing config.json)
if [[ -n "${ENDPOINT}" && -n "${BOOTSTRAP_TOKEN}" ]]; then
  su -s /bin/sh misslsf-agent -c "/usr/local/bin/misslsf-agent --register --endpoint '${ENDPOINT}' --bootstrap-token '${BOOTSTRAP_TOKEN}' --iface '${IFACE}'"
fi

cat >/etc/systemd/system/misslsf-agent-boot.service <<EOF
[Unit]
Description=misslsf Boot Fail-Closed Guard (keeps owner peers, blocks guests until cloud sync)
After=wg-quick@${IFACE}.service
Before=misslsf-agent.service

[Service]
Type=oneshot
User=misslsf-agent
ExecStart=/usr/local/bin/misslsf-agent --boot-enforce --iface ${IFACE}

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/misslsf-agent.service <<EOF
[Unit]
Description=misslsf Minimal WireGuard Member & Usage Agent
After=network-online.target wg-quick@${IFACE}.service misslsf-agent-boot.service
Wants=network-online.target

[Service]
Type=simple
User=misslsf-agent
ExecStart=/usr/local/bin/misslsf-agent --iface ${IFACE}
Restart=always
RestartSec=5
NoNewPrivileges=false
ProtectSystem=strict
ReadWritePaths=/var/lib/misslsf-agent /etc/wireguard

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable misslsf-agent-boot.service misslsf-agent.service
systemctl restart misslsf-agent.service
echo "[misslsf-agent] Installed & running in observe_only mode. Claim existing peers in the Android app before enabling strict whitelist."
