#!/usr/bin/env bash
# Cleanly removes misslsf-agent & helper without touching WireGuard keys or VPN networking.
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "Please run as root (sudo)." >&2; exit 1; }

systemctl disable --now misslsf-agent.service misslsf-agent-boot.service 2>/dev/null || true
rm -f /etc/systemd/system/misslsf-agent.service /etc/systemd/system/misslsf-agent-boot.service
systemctl daemon-reload
rm -f /etc/sudoers.d/misslsf-agent
rm -rf /etc/misslsf-agent
rm -f /usr/local/bin/misslsf-agent /usr/local/bin/misslsf-wg-helper

echo "[misslsf-agent] Uninstalled binaries and systemd units."
echo "Note: Your WireGuard config (/etc/wireguard/) and pre-misslsf backup (/etc/wireguard/misslsf-backups/, older installs: /var/lib/misslsf-agent/backups/) were preserved."
