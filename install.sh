#!/usr/bin/env bash
set -euo pipefail

REPO_RAW_URL="${PROXMOCK_REPO_URL:-https://raw.githubusercontent.com/oliverdoughty5667-max/proxmock-nexu/main}"
APP_PORT="${PROXMOCK_PORT:-3080}"

[[ $EUID -eq 0 ]] || { echo "Run as root on a Proxmox VE host." >&2; exit 1; }
command -v pct >/dev/null 2>&1 || { echo "pct not found." >&2; exit 1; }

NODE_NAME=$(hostname -s)
HOST_IP=$(hostname -I | awk '{print $1}')
DEFAULT_CTID=$(pvesh get /cluster/nextid 2>/dev/null || echo "115")
DEFAULT_TMPL_STORE=$(pvesm status -content vztmpl 2>/dev/null | awk 'NR==2 {print $1}')
DEFAULT_TMPL_STORE="${DEFAULT_TMPL_STORE:-local}"
DEFAULT_ROOT_STORE=$(pvesm status -content rootdir 2>/dev/null | awk 'NR==2 {print $1}')
DEFAULT_ROOT_STORE="${DEFAULT_ROOT_STORE:-local-lvm}"

if [[ -e /dev/tty ]]; then
  read -rp "Container ID [${DEFAULT_CTID}]: " CTID < /dev/tty || true
  CTID="${CTID:-$DEFAULT_CTID}"
  read -rp "Rootfs Storage [${DEFAULT_ROOT_STORE}]: " ROOT_STORE < /dev/tty || true
  ROOT_STORE="${ROOT_STORE:-$DEFAULT_ROOT_STORE}"
  read -rp "Template Storage [${DEFAULT_TMPL_STORE}]: " TMPL_STORE < /dev/tty || true
  TMPL_STORE="${TMPL_STORE:-$DEFAULT_TMPL_STORE}"
  read -rp "IPv4 CIDR (e.g. 192.168.1.180/24 or dhcp) [dhcp]: " NET_IP < /dev/tty || true
  NET_IP="${NET_IP:-dhcp}"
else
  CTID="$DEFAULT_CTID"
  ROOT_STORE="$DEFAULT_ROOT_STORE"
  TMPL_STORE="$DEFAULT_TMPL_STORE"
  NET_IP="dhcp"
fi

pveam update >/dev/null
TEMPLATE_NAME=$(pveam available --section system | awk '/debian-12-standard/ {print $2}' | sort -V | tail -n 1)
pveam list "$TMPL_STORE" | grep -q "$TEMPLATE_NAME" || pveam download "$TMPL_STORE" "$TEMPLATE_NAME"

pct create "$CTID" "${TMPL_STORE}:vztmpl/${TEMPLATE_NAME}" \
  --hostname proxmock --cores 2 --memory 1024 --swap 512 \
  --storage "$ROOT_STORE" --rootfs "${ROOT_STORE}:4" \
  --net0 "name=eth0,bridge=vmbr0,ip=${NET_IP}" \
  --unprivileged 1 --features nesting=1 --onboot 1 --start 1

sleep 4
CT_IP=$(pct exec "$CTID" -- hostname -I 2>/dev/null | awk '{print $1}' || true)
pct exec "$CTID" -- bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 curl ca-certificates >/dev/null"

pveum user add proxmock@pve --comment "ProxMock Nexus" 2>/dev/null || true
pveum aclmod / -user proxmock@pve -role Administrator 2>/dev/null || true
pveum user token remove proxmock@pve proxmock-token >/dev/null 2>&1 || true
PVE_TOKEN_SECRET=$(pveum user token add proxmock@pve proxmock-token --privsep 0 --output-format json 2>/dev/null | python3 -c "import sys, json; print(json.load(sys.stdin).get('value', ''))" 2>/dev/null || true)

pct exec "$CTID" -- mkdir -p /opt/proxmock/data /opt/proxmock/web
pct exec "$CTID" -- curl -fsSL "${REPO_RAW_URL}/app/server.py" -o /opt/proxmock/server.py
pct exec "$CTID" -- curl -fsSL "${REPO_RAW_URL}/app/web/index.html" -o /opt/proxmock/web/index.html
pct exec "$CTID" -- chmod +x /opt/proxmock/server.py

pct exec "$CTID" -- python3 -c "
import json
cfg = {
    'proxmox': {'url': 'https://${HOST_IP}:8006', 'node': '${NODE_NAME}', 'token_id': 'proxmock@pve!proxmock-token', 'token_secret': '${PVE_TOKEN_SECRET}', 'verify_ssl': False},
    'idrac': {'url': 'https://192.168.1.196', 'username': 'root', 'password': '', 'verify_ssl': False},
    'backend': {'port': ${APP_PORT}},
    'ui': {'title': 'ProxMock Nexus'}
}
with open('/opt/proxmock/data/config.json', 'w', encoding='utf-8') as f:
    json.dump(cfg, f, indent=2)
"

pct exec "$CTID" -- bash -c "cat << 'UNIT' > /etc/systemd/system/proxmock-nexus.service
[Unit]
Description=ProxMock Nexus
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/proxmock
ExecStart=/usr/bin/python3 /opt/proxmock/server.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now proxmock-nexus.service"

echo "Installed ProxMock Nexus on CT ${CTID} -> http://${CT_IP:-<ct-ip>}:${APP_PORT} (login: admin / admin123)"
