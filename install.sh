#!/usr/bin/env bash
set -euo pipefail

REPO_RAW_URL="${PROXMOCK_REPO_URL:-https://raw.githubusercontent.com/oliverdoughty5667-max/proxmock-nexu/main}"

if [[ "${1:-}" == "--update" ]]; then
  echo "=== ProxMock Nexus Container Updater ==="
  TARGET_CTID="${2:-$(pct list | awk '/proxmock/ {print $1; exit}')}"
  [[ -n "$TARGET_CTID" ]] || { echo "Error: Specify CTID: $0 --update <CTID>" >&2; exit 1; }
  echo "Updating container $TARGET_CTID from $REPO_RAW_URL ..."
  pct exec "$TARGET_CTID" -- bash -c "
    mkdir -p /tmp/pmn_upd /opt/proxmock/data
    cp -a /opt/proxmock/data/. /tmp/pmn_upd/ 2>/dev/null || true
    curl -fsSL '${REPO_RAW_URL}/app/server.py' -o /opt/proxmock/server.py
    curl -fsSL '${REPO_RAW_URL}/app/web/index.html' -o /opt/proxmock/web/index.html
    cp -a /tmp/pmn_upd/. /opt/proxmock/data/ 2>/dev/null || true
    rm -rf /tmp/pmn_upd
    systemctl restart proxmock-nexus.service
  "
  echo "Container $TARGET_CTID updated and restarted."
  exit 0
fi

APP_PORT="${PROXMOCK_PORT:-3080}"

[[ $EUID -eq 0 ]] || { echo "Error: Run as root on a Proxmox VE host." >&2; exit 1; }
command -v pct >/dev/null 2>&1 || { echo "Error: 'pct' not found. Run on a Proxmox VE node." >&2; exit 1; }

NODE_NAME=$(hostname -s)
HOST_IP=$(hostname -I | awk '{print $1}')

DEFAULT_CTID=$(pvesh get /cluster/nextid 2>/dev/null || echo "116")
DEFAULT_ROOT_STORE=$(pvesm status -content rootdir 2>/dev/null | awk 'NR==2 {print $1}')
DEFAULT_ROOT_STORE="${DEFAULT_ROOT_STORE:-local-lvm}"
DEFAULT_TMPL_STORE=$(pvesm status -content vztmpl 2>/dev/null | awk 'NR==2 {print $1}')
DEFAULT_TMPL_STORE="${DEFAULT_TMPL_STORE:-local}"

echo "=== ProxMock Nexus LXC Installer ==="
echo "Available storages:"
pvesm status | awk 'NR>1 {printf "  - %s (%s)\n", $1, $2}'
echo ""

if [[ -e /dev/tty ]]; then
  read -rp "Container ID (number) [${DEFAULT_CTID}]: " CTID < /dev/tty || true
  CTID="${CTID:-$DEFAULT_CTID}"

  read -rp "Container Hostname [proxmock]: " CT_HOSTNAME < /dev/tty || true
  CT_HOSTNAME="${CT_HOSTNAME:-proxmock}"

  read -rp "Rootfs Storage [${DEFAULT_ROOT_STORE}]: " ROOT_STORE < /dev/tty || true
  ROOT_STORE="${ROOT_STORE:-$DEFAULT_ROOT_STORE}"

  read -rp "Template Storage [${DEFAULT_TMPL_STORE}]: " TMPL_STORE < /dev/tty || true
  TMPL_STORE="${TMPL_STORE:-$DEFAULT_TMPL_STORE}"

  read -rp "Network Bridge [vmbr0]: " BRIDGE < /dev/tty || true
  BRIDGE="${BRIDGE:-vmbr0}"

  read -rp "IPv4 CIDR (e.g. 192.168.1.180/24 or dhcp) [dhcp]: " NET_IP < /dev/tty || true
  NET_IP="${NET_IP:-dhcp}"

  NET_GW=""
  if [[ "$NET_IP" != "dhcp" ]]; then
    read -rp "Gateway IP (leave blank if none): " NET_GW < /dev/tty || true
  fi
else
  CTID="$DEFAULT_CTID"
  CT_HOSTNAME="proxmock"
  ROOT_STORE="$DEFAULT_ROOT_STORE"
  TMPL_STORE="$DEFAULT_TMPL_STORE"
  BRIDGE="vmbr0"
  NET_IP="dhcp"
  NET_GW=""
fi

[[ "$CTID" =~ ^[0-9]+$ ]] || { echo "Error: Container ID must be a number (e.g. 116)." >&2; exit 1; }
[[ "$CT_HOSTNAME" =~ ^[a-zA-Z0-9-]+$ ]] || { echo "Error: Hostname may only contain letters, numbers, and hyphens." >&2; exit 1; }
pvesm status --storage "$ROOT_STORE" >/dev/null 2>&1 || { echo "Error: Storage '$ROOT_STORE' does not exist." >&2; exit 1; }
pvesm status --storage "$TMPL_STORE" >/dev/null 2>&1 || { echo "Error: Storage '$TMPL_STORE' does not exist." >&2; exit 1; }
if pct status "$CTID" >/dev/null 2>&1; then
  echo "Error: Container ID $CTID already exists." >&2
  exit 1
fi
if [[ "$NET_IP" != "dhcp" && ! "$NET_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]]; then
  echo "Error: Invalid IPv4 CIDR '$NET_IP'. Use 'dhcp' or format like 192.168.1.180/24." >&2
  exit 1
fi

echo "Updating template list and checking Debian 12 template..."
pveam update >/dev/null
TEMPLATE_NAME=$(pveam available --section system | awk '/debian-12-standard/ {print $2}' | sort -V | tail -n 1)
[[ -n "$TEMPLATE_NAME" ]] || { echo "Error: Could not find a Debian 12 template." >&2; exit 1; }

if ! pveam list "$TMPL_STORE" | grep -q "$TEMPLATE_NAME"; then
  echo "Downloading $TEMPLATE_NAME to $TMPL_STORE..."
  pveam download "$TMPL_STORE" "$TEMPLATE_NAME"
fi

NET_OPT="name=eth0,bridge=${BRIDGE},ip=${NET_IP}"
[[ -n "$NET_GW" ]] && NET_OPT="${NET_OPT},gw=${NET_GW}"

echo "Creating LXC container $CTID ($CT_HOSTNAME)..."
pct create "$CTID" "${TMPL_STORE}:vztmpl/${TEMPLATE_NAME}" \
  --hostname "$CT_HOSTNAME" \
  --cores 2 \
  --memory 1024 \
  --swap 512 \
  --storage "$ROOT_STORE" \
  --rootfs "${ROOT_STORE}:4" \
  --net0 "$NET_OPT" \
  --unprivileged 1 \
  --features nesting=1 \
  --onboot 1 \
  --start 1

sleep 4
CT_IP=$(pct exec "$CTID" -- hostname -I 2>/dev/null | awk '{print $1}' || true)

echo "Installing runtime packages inside CT $CTID..."
pct exec "$CTID" -- bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 curl ca-certificates >/dev/null"

echo "Provisioning Proxmox API token for ProxMock..."
pveum user add proxmock@pve --comment "ProxMock Nexus" 2>/dev/null || true
pveum aclmod / -user proxmock@pve -role Administrator 2>/dev/null || true
pveum user token remove proxmock@pve proxmock-token >/dev/null 2>&1 || true
PVE_TOKEN_SECRET=$(pveum user token add proxmock@pve proxmock-token --privsep 0 --output-format json 2>/dev/null | python3 -c "import sys, json; print(json.load(sys.stdin).get('value', ''))" 2>/dev/null || true)

echo "Downloading ProxMock Nexus files..."
pct exec "$CTID" -- mkdir -p /opt/proxmock/data /opt/proxmock/web
pct exec "$CTID" -- curl -fsSL "${REPO_RAW_URL}/app/server.py" -o /opt/proxmock/server.py
pct exec "$CTID" -- curl -fsSL "${REPO_RAW_URL}/app/web/index.html" -o /opt/proxmock/web/index.html
pct exec "$CTID" -- chmod +x /opt/proxmock/server.py

pct exec "$CTID" -- python3 -c "
import json
cfg = {
    'proxmox': {
        'url': 'https://${HOST_IP}:8006',
        'node': '${NODE_NAME}',
        'token_id': 'proxmock@pve!proxmock-token',
        'token_secret': '${PVE_TOKEN_SECRET}',
        'verify_ssl': False
    },
    'idrac': {
        'url': 'https://192.168.1.196',
        'username': 'root',
        'password': '',
        'verify_ssl': False
    },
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

echo ""
echo "ProxMock Nexus is running on CT $CTID!"
echo "  Web UI : http://${CT_IP:-<container-ip>}:${APP_PORT}"
echo "  Login  : admin / admin123"
