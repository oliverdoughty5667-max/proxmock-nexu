#!/usr/bin/env python3
import base64
import collections
import hashlib
import http.server
import json
import os
import re
import secrets
import select
import socket
import socketserver
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_DIR = "/opt/proxmock"
DATA_DIR = os.path.join(BASE_DIR, "data")
WEB_DIR = os.path.join(BASE_DIR, "web")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
USERS_PATH = os.path.join(DATA_DIR, "users.json")
AUDIT_PATH = os.path.join(DATA_DIR, "audit.json")

SESSIONS = {}
WS_TICKETS = {}
APP_LOGS = collections.deque(maxlen=250)
INTENTIONAL_STOPS = {}
NET_SAMPLE = {"ts": 0.0, "rx": 0, "tx": 0, "rx_mbps": 0.0, "tx_mbps": 0.0}

PVE_LOCK_SEM = threading.Semaphore(1)
API_CACHE = {}
CACHE_LOCKS = {}
CACHE_MASTER_LOCK = threading.Lock()
PVE_LAST_TS = 0.0

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

ROLE_DEFAULTS = {
    "Admin": {
        "can_open_console": True,
        "can_power_guests": True,
        "can_edit_guests": True,
        "can_create_guests": True,
        "can_manage_backups": True,
        "can_power_host": True,
        "can_control_idrac": True,
        "can_manage_updates": True,
        "can_view_logs": True,
        "can_manage_settings": True
    },
    "Operator": {
        "can_open_console": True,
        "can_power_guests": True,
        "can_edit_guests": True,
        "can_create_guests": True,
        "can_manage_backups": True,
        "can_power_host": False,
        "can_control_idrac": True,
        "can_manage_updates": False,
        "can_view_logs": True,
        "can_manage_settings": False
    },
    "Viewer": {
        "can_open_console": False,
        "can_power_guests": False,
        "can_edit_guests": False,
        "can_create_guests": False,
        "can_manage_backups": False,
        "can_power_host": False,
        "can_control_idrac": False,
        "can_manage_updates": False,
        "can_view_logs": True,
        "can_manage_settings": False
    }
}

DEFAULT_BOOKMARKS = [
    {"name": "Proxmox VE", "url": "https://192.168.1.150:8006"},
    {"name": "Dell iDRAC", "url": "https://192.168.1.196"},
    {"name": "OPNsense", "url": "https://192.168.1.1"}
]


def cached_fetch(key: str, ttl: float, fn):
    now = time.time()
    entry = API_CACHE.get(key)
    if entry and (now - entry["ts"]) < ttl:
        return entry["data"]
    with CACHE_MASTER_LOCK:
        lock = CACHE_LOCKS.setdefault(key, threading.Lock())
    with lock:
        now = time.time()
        entry = API_CACHE.get(key)
        if entry and (now - entry["ts"]) < ttl:
            return entry["data"]
        data = fn()
        API_CACHE[key] = {"ts": time.time(), "data": data}
        return data


def _pve_ttl(endpoint: str) -> float:
    if "/apt/" in endpoint or endpoint.endswith("/version"):
        return 180.0
    if "/services" in endpoint or "/disks/" in endpoint:
        return 60.0
    if endpoint.endswith("/storage"):
        return 45.0
    if "/content" in endpoint or "/agent/" in endpoint or endpoint.endswith("/config"):
        return 30.0
    if "/tasks" in endpoint or "/syslog" in endpoint:
        return 15.0
    return 4.0


def resolve_permissions(user_record: dict) -> dict:
    role = user_record.get("role", "Viewer")
    base = dict(ROLE_DEFAULTS.get(role, ROLE_DEFAULTS["Viewer"]))
    if user_record.get("username") == "admin":
        return dict(ROLE_DEFAULTS["Admin"])
    custom = user_record.get("permissions")
    if isinstance(custom, dict):
        for k in base:
            if k in custom:
                base[k] = bool(custom[k])
    return base


def log_event(level: str, source: str, message: str):
    APP_LOGS.appendleft({
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "level": level.upper(),
        "source": source,
        "message": str(message)
    })


def load_json(path: str, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path: str, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def record_audit(username: str, action: str, target: str, details: str = ""):
    entries = load_json(AUDIT_PATH, [])
    entries.insert(0, {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "username": username or "system",
        "action": action,
        "target": target,
        "details": details
    })
    save_json(AUDIT_PATH, entries[:400])


def hash_password(password: str, salt: str = None) -> dict:
    if not salt:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return {"salt": salt, "hash": digest}


def verify_password(password: str, record: dict) -> bool:
    check = hash_password(password, record["salt"])
    return secrets.compare_digest(check["hash"], record["hash"])


def ensure_users():
    if not os.path.exists(USERS_PATH):
        creds = hash_password("admin123")
        users = {
            "admin": {
                "username": "admin",
                "role": "Admin",
                "display_name": "Oliver (Administrator)",
                "permissions": dict(ROLE_DEFAULTS["Admin"]),
                "salt": creds["salt"],
                "hash": creds["hash"],
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S")
            }
        }
        save_json(USERS_PATH, users)


def pve_request(cfg: dict, endpoint: str, method: str = "GET", data: dict = None, silent_error: bool = False):
    if method != "GET":
        API_CACHE.clear()
        return _pve_http_call(cfg, endpoint, method, data, silent_error)

    ttl = _pve_ttl(endpoint)
    now = time.time()
    hit = API_CACHE.get(endpoint)
    if hit and (now - hit["ts"]) < ttl:
        return hit["data"]

    with CACHE_MASTER_LOCK:
        ep_lock = CACHE_LOCKS.setdefault(endpoint, threading.Lock())

    with ep_lock:
        now = time.time()
        hit = API_CACHE.get(endpoint)
        if hit and (now - hit["ts"]) < ttl:
            return hit["data"]
        out = _pve_http_call(cfg, endpoint, method, data, silent_error)
        API_CACHE[endpoint] = {"ts": time.time(), "data": out}
        return out


def _pve_http_call(cfg: dict, endpoint: str, method: str = "GET", data: dict = None, silent_error: bool = False):
    global PVE_LAST_TS
    pve = cfg["proxmox"]
    base = pve["url"].rstrip("/")
    url = f"{base}/api2/json{endpoint}"
    headers = {
        "Authorization": f"PVEAPIToken={pve['token_id']}={pve['token_secret']}",
        "Accept": "application/json"
    }
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    ctx = None if pve.get("verify_ssl", False) else SSL_CTX
    timeout_sec = 3 if "/agent/" in endpoint else 12
    try:
        with PVE_LOCK_SEM:
            wait = 0.25 - (time.time() - PVE_LAST_TS)
            if wait > 0:
                time.sleep(wait)
            PVE_LAST_TS = time.time()
            try:
                with urllib.request.urlopen(req, timeout=timeout_sec, context=ctx) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw).get("data")
            except Exception:
                time.sleep(1.0)
                raise
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        if not silent_error:
            log_event("ERROR", "Proxmox API", f"{method} {endpoint} -> HTTP {exc.code}: {err_body[:240]}")
        raise RuntimeError(f"HTTP {exc.code}: {err_body[:180]}")
    except Exception as exc:
        if not silent_error:
            log_event("ERROR", "Proxmox API", f"{method} {endpoint} -> {exc}")
        raise


def scan_open_ports(ip: str) -> list:
    if not ip or not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$", ip):
        return []
    candidate_ports = [
        (80, "http", "HTTP"),
        (443, "https", "HTTPS"),
        (8006, "https", "Proxmox"),
        (8080, "http", "Web :8080"),
        (8123, "http", "Home Assistant"),
        (3000, "http", "App :3000"),
        (9000, "http", "Portainer"),
        (9090, "http", "Web :9090"),
        (22, "ssh", "SSH")
    ]
    found = []
    for port, proto, label in candidate_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.06)
        try:
            if s.connect_ex((ip, port)) == 0:
                url = f"{proto}://{ip}:{port}" if proto in ("http", "https") and port not in (80, 443) else (f"{proto}://{ip}" if proto in ("http", "https") else "")
                found.append({"port": port, "proto": proto, "label": label, "url": url})
        except Exception:
            pass
        finally:
            s.close()
    return found


def get_guest_network_info(cfg: dict, node: str, gtype: str, vmid: int) -> dict:
    ips = []
    interfaces = []
    note = ""

    if gtype == "lxc":
        try:
            ifaces = pve_request(cfg, f"/nodes/{node}/lxc/{vmid}/interfaces", silent_error=True) or []
            for iface in ifaces:
                name = iface.get("name", "")
                if name == "lo":
                    continue
                inet = iface.get("inet", "")
                inet6 = iface.get("inet6", "")
                mac = iface.get("hwaddr", "")
                if inet:
                    ips.append(inet.split("/")[0])
                interfaces.append({"name": name, "ipv4": inet, "ipv6": inet6, "mac": mac})
        except Exception as exc:
            note = f"Interface notice: {exc}"

        if not ips:
            try:
                gcfg = pve_request(cfg, f"/nodes/{node}/lxc/{vmid}/config", silent_error=True) or {}
                for k, v in gcfg.items():
                    if k.startswith("net") and isinstance(v, str):
                        m_ip = re.search(r"ip=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", v)
                        m_mac = re.search(r"hwaddr=([0-9A-Fa-f:]+)", v)
                        if m_ip:
                            ips.append(m_ip.group(1))
                        interfaces.append({
                            "name": k,
                            "ipv4": m_ip.group(1) if m_ip else "DHCP / Dynamic",
                            "ipv6": "",
                            "mac": m_mac.group(1) if m_mac else ""
                        })
            except Exception:
                pass
    else:
        gcfg = {}
        try:
            gcfg = pve_request(cfg, f"/nodes/{node}/qemu/{vmid}/config", silent_error=True) or {}
        except Exception:
            pass
        agent_flag = str(gcfg.get("agent", ""))
        agent_enabled = agent_flag.startswith("1") or "enabled=1" in agent_flag
        if agent_enabled:
            try:
                res = pve_request(cfg, f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces", silent_error=True) or {}
                for iface in res.get("result", []):
                    name = iface.get("name", "")
                    if name == "lo" or "Loopback" in name:
                        continue
                    mac = iface.get("hardware-address", "")
                    v4_list = []
                    v6_list = []
                    for addr in iface.get("ip-addresses", []):
                        ip_val = addr.get("ip-address", "")
                        atype = addr.get("ip-address-type", "")
                        prefix = addr.get("prefix", "")
                        if atype == "ipv4" and not ip_val.startswith("127."):
                            ips.append(ip_val)
                            v4_list.append(f"{ip_val}/{prefix}" if prefix != "" else ip_val)
                        elif atype == "ipv6" and not ip_val.startswith("fe80") and ip_val != "::1":
                            v6_list.append(f"{ip_val}/{prefix}" if prefix != "" else ip_val)
                    interfaces.append({
                        "name": name,
                        "ipv4": ", ".join(v4_list),
                        "ipv6": ", ".join(v6_list),
                        "mac": mac
                    })
            except Exception:
                note = "Guest Agent no response"
        else:
            note = "Guest Agent disabled"

        if not interfaces:
            for k, v in gcfg.items():
                if k.startswith("net") and isinstance(v, str):
                    m_mac = re.search(r"=([0-9A-Fa-f:]{17})", v)
                    m_br = re.search(r"bridge=([^,]+)", v)
                    interfaces.append({
                        "name": f"{k} ({m_br.group(1) if m_br else 'bridge'})",
                        "ipv4": "Requires Guest Agent",
                        "ipv6": "",
                        "mac": m_mac.group(1) if m_mac else ""
                    })

    unique_ips = list(dict.fromkeys(ips))
    services = scan_open_ports(unique_ips[0]) if unique_ips else []
    return {
        "vmid": vmid,
        "type": gtype,
        "ips": unique_ips,
        "services": services,
        "interfaces": interfaces,
        "note": note
    }


def idrac_request(cfg: dict, endpoint: str, method: str = "GET", payload: dict = None, silent_error: bool = False):
    idrac = cfg["idrac"]
    base = idrac["url"].rstrip("/")
    url = f"{base}{endpoint}"
    token = base64.b64encode(f"{idrac['username']}:{idrac['password']}".encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {token}", "Accept": "application/json"}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    ctx = None if idrac.get("verify_ssl", False) else SSL_CTX
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {"status": "ok"}
    except Exception as exc:
        if not silent_error:
            log_event("ERROR", "Dell iDRAC", f"{method} {endpoint} -> {exc}")
        raise


def send_wol_packet(mac_str: str):
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac_str)
    if len(cleaned) != 12:
        raise ValueError("MAC address must contain 12 hex digits")
    magic = b"\xff" * 6 + bytes.fromhex(cleaned) * 16
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.sendto(magic, ("255.255.255.255", 9))
        sock.sendto(magic, ("192.168.1.255", 9))
    finally:
        sock.close()


def send_webhook_alert(cfg: dict, title: str, text: str, level: str = "warning"):
    url = (cfg.get("alerts", {}).get("webhook_url") or "").strip()
    if not url:
        return False
    color = 15548997 if level == "critical" else (16776960 if level == "warning" else 5763719)
    payload = {
        "content": f"**[{title}]** {text}",
        "embeds": [{"title": title, "description": text, "color": color}]
    }
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=8, context=SSL_CTX) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def background_alert_loop():
    last_states = {}
    storage_alerted = {}
    while True:
        time.sleep(30)
        try:
            cfg = load_json(CONFIG_PATH, {})
            alerts = cfg.get("alerts", {})
            if not alerts.get("enabled") or not alerts.get("webhook_url"):
                continue
            node = cfg.get("proxmox", {}).get("node", "OliversNAS")
            qemu = pve_request(cfg, f"/nodes/{node}/qemu", silent_error=True) or []
            lxc = pve_request(cfg, f"/nodes/{node}/lxc", silent_error=True) or []
            for g in qemu + lxc:
                vmid = int(g.get("vmid", 0))
                status = g.get("status", "")
                name = g.get("name", f"ID {vmid}")
                if last_states.get(vmid) == "running" and status == "stopped":
                    if time.time() - INTENTIONAL_STOPS.get(vmid, 0) > 90:
                        send_webhook_alert(cfg, f"Workload Stopped ({vmid})", f"**{name}** (`{vmid}`) stopped unexpectedly.", "critical")
                last_states[vmid] = status
            threshold = int(alerts.get("storage_threshold", 85))
            for s in (pve_request(cfg, f"/nodes/{node}/storage", silent_error=True) or []):
                tot = s.get("total") or 0
                used = s.get("used") or 0
                if tot > 0:
                    pct = int((used / tot) * 100)
                    sname = s.get("storage", "unknown")
                    if pct >= threshold and time.time() - storage_alerted.get(sname, 0) > 21600:
                        storage_alerted[sname] = time.time()
                        send_webhook_alert(cfg, f"Storage Warning ({sname})", f"Storage **{sname}** is at **{pct}%**.", "warning")
        except Exception:
            pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True



GITHUB_REPO_API = "https://api.github.com/repos/oliverdoughty5667-max/proxmock-nexu"
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/oliverdoughty5667-max/proxmock-nexu/main"
APP_VERSION = "2.0.0"

def check_github_update():
    import urllib.request, json
    req = urllib.request.Request(f"{GITHUB_REPO_API}/commits/main", headers={"User-Agent": "ProxMock-Nexus/2.0.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    latest_sha = (data.get("sha") or "")[:12]
    commit_msg = ((data.get("commit") or {}).get("message") or "").splitlines()[0]
    ver_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".remote_sha")
    current_sha = ""
    if os.path.exists(ver_file):
        with open(ver_file, "r", encoding="utf-8") as vf:
            current_sha = vf.read().strip()
    return {
        "current_version": APP_VERSION,
        "latest_sha": latest_sha,
        "current_sha": current_sha,
        "commit_message": commit_msg,
        "update_available": bool(latest_sha and latest_sha != current_sha)
    }

def apply_github_update():
    import urllib.request, json, shutil, subprocess
    base_dir = os.path.dirname(os.path.abspath(__file__))
    backup_dir = "/tmp/proxmock_v2_backup"
    shutil.rmtree(backup_dir, ignore_errors=True)
    os.makedirs(backup_dir, exist_ok=True)
    data_dir = os.path.join(base_dir, "data")
    if os.path.exists(data_dir):
        shutil.copytree(data_dir, os.path.join(backup_dir, "data"), dirs_exist_ok=True)
    files_to_pull = [
        ("app/server.py", os.path.join(base_dir, "server.py")),
        ("app/web/index.html", os.path.join(base_dir, "web", "index.html")),
    ]
    for repo_rel, dest_path in files_to_pull:
        req = urllib.request.Request(f"{GITHUB_RAW_BASE}/{repo_rel}", headers={"User-Agent": "ProxMock-Nexus/2.0.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw_bytes = resp.read()
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        with open(dest_path, "wb") as out:
            out.write(raw_bytes)
    if os.path.exists(os.path.join(backup_dir, "data")):
        shutil.copytree(os.path.join(backup_dir, "data"), data_dir, dirs_exist_ok=True)
    info = check_github_update()
    if info.get("latest_sha"):
        with open(os.path.join(base_dir, ".remote_sha"), "w", encoding="utf-8") as vf:
            vf.write(info["latest_sha"])
    subprocess.Popen(["bash", "-c", "sleep 2 && systemctl restart proxmock-nexus"])
    return {"ok": True, "version": APP_VERSION, "sha": info.get("latest_sha", ""), "message": "Update applied; restarting service..."}

class ProxMockHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WEB_DIR, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def send_json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw else {}

    def get_session(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            sess = SESSIONS.get(auth[7:].strip())
            if sess and sess["expires"] > time.time():
                u_rec = load_json(USERS_PATH, {}).get(sess["username"])
                if u_rec:
                    sess["role"] = u_rec.get("role", sess["role"])
                    sess["permissions"] = resolve_permissions(u_rec)
                return sess
        return None

    def require_auth(self, perm: str = None):
        sess = self.get_session()
        if not sess:
            self.send_json(401, {"error": "Session expired or unauthorized"})
            return None
        if perm and not sess.get("permissions", {}).get(perm, False):
            self.send_json(403, {"error": f"Permission denied ({perm})"})
            return None
        return sess

    def handle_terminal_websocket(self, qs: dict):
        ticket_info = WS_TICKETS.pop(qs.get("token", [""])[0], None)
        if not ticket_info or ticket_info["expires"] < time.time():
            self.send_error(403, "Invalid or expired terminal token")
            return
        ws_key = self.headers.get("Sec-WebSocket-Key", "")
        if not ws_key:
            self.send_error(400, "Missing Sec-WebSocket-Key")
            return
        cfg = load_json(CONFIG_PATH, {})
        pve = cfg.get("proxmox", {})
        parsed_pve = urllib.parse.urlparse(pve.get("url", "https://192.168.1.150:8006"))
        pve_host = parsed_pve.hostname or "192.168.1.150"
        pve_port = parsed_pve.port or 8006
        node = ticket_info["node"]
        port = ticket_info["port"]
        pve_ticket = urllib.parse.quote(ticket_info["ticket"], safe="")
        ws_path = f"/api2/json/nodes/{node}/vncwebsocket?port={port}&vncticket={pve_ticket}"
        raw_sock = socket.create_connection((pve_host, pve_port), timeout=10)
        pve_sock = SSL_CTX.wrap_socket(raw_sock, server_hostname=pve_host)
        upstream_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        handshake = (
            f"GET {ws_path} HTTP/1.1\r\n"
            f"Host: {pve_host}:{pve_port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {upstream_key}\r\n"
            f"Sec-WebSocket-Protocol: binary\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Authorization: PVEAPIToken={pve['token_id']}={pve['token_secret']}\r\n\r\n"
        ).encode("utf-8")
        pve_sock.sendall(handshake)
        resp_buf = b""
        while b"\r\n\r\n" not in resp_buf:
            chunk = pve_sock.recv(1024)
            if not chunk:
                pve_sock.close()
                self.send_error(502, "Proxmox closed WebSocket handshake")
                return
            resp_buf += chunk
        first_line = resp_buf.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
        if "101" not in first_line:
            pve_sock.close()
            self.send_error(502, f"Proxmox rejected stream: {first_line}")
            return
        extra_upstream = resp_buf.split(b"\r\n\r\n", 1)[1]
        accept_val = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("utf-8")).digest()
        ).decode("ascii")
        self.connection.sendall((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Protocol: binary\r\n"
            f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
        ).encode("utf-8"))
        if extra_upstream:
            self.connection.sendall(extra_upstream)
        client_sock = self.connection
        client_sock.setblocking(False)
        pve_sock.setblocking(False)
        try:
            while True:
                rlist, _, _ = select.select([client_sock, pve_sock], [], [], 60.0)
                if not rlist:
                    continue
                if client_sock in rlist:
                    data = client_sock.recv(8192)
                    if not data:
                        break
                    pve_sock.sendall(data)
                if pve_sock in rlist:
                    data = pve_sock.recv(8192)
                    if not data:
                        break
                    client_sock.sendall(data)
        except Exception:
            pass
        finally:
            try:
                pve_sock.close()
            except Exception:
                pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/ws/term" and self.headers.get("Upgrade", "").lower() == "websocket":
            return self.handle_terminal_websocket(qs)
        if path == "/api/public/branding":
            return self.send_json(200, {"ui": load_json(CONFIG_PATH, {}).get("ui", {})})
        if path == "/api/auth/me":
            sess = self.require_auth()
            return self.send_json(200, {"user": sess}) if sess else None
        if path == "/api/config":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            safe_cfg = json.loads(json.dumps(cfg))
            safe_cfg.setdefault("bookmarks", DEFAULT_BOOKMARKS)
            safe_cfg.setdefault("wol_devices", [])
            safe_cfg.setdefault("alerts", {"enabled": False, "webhook_url": "", "storage_threshold": 85})
            if not sess.get("permissions", {}).get("can_manage_settings"):
                safe_cfg["proxmox"]["token_secret"] = "••••••••••••"
                safe_cfg["idrac"]["password"] = "••••••••"
            return self.send_json(200, safe_cfg)
        if path == "/api/profile":
            sess = self.require_auth()
            if not sess:
                return
            users = load_json(USERS_PATH, {})
            u = users.get(sess["username"], {})
            return self.send_json(200, {
                "username": sess["username"],
                "display_name": u.get("display_name", sess.get("display_name", sess["username"])),
                "role": sess.get("role", u.get("role", "Viewer")),
                "avatar_color": u.get("avatar_color", "#38bdf8"),
                "avatar_initials": u.get("avatar_initials", ""),
                "permissions": sess.get("permissions", {})
            })
        if path == "/api/pve/snapshots":
            sess = self.require_auth()
            if not sess:
                return
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            node = q.get("node", [load_json(CONFIG_PATH, {}).get("proxmox", {}).get("node", "OliversNAS")])[0]
            gtype = q.get("type", ["lxc"])[0]
            vmid = q.get("vmid", [""])[0]
            if not vmid:
                return self.send_json(400, {"error": "Missing vmid"})
            try:
                snaps = pve_request(load_json(CONFIG_PATH, {}), f"/nodes/{node}/{gtype}/{vmid}/snapshot") or []
                return self.send_json(200, {"snapshots": snaps})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/pve/zfs":
            sess = self.require_auth()
            if not sess:
                return
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            node = q.get("node", [load_json(CONFIG_PATH, {}).get("proxmox", {}).get("node", "OliversNAS")])[0]
            try:
                pools = pve_request(load_json(CONFIG_PATH, {}), f"/nodes/{node}/disks/zfs") or []
                stores = pve_request(load_json(CONFIG_PATH, {}), f"/nodes/{node}/storage") or []
                return self.send_json(200, {"pools": pools, "storages": stores})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/update/check":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            try:
                return self.send_json(200, check_github_update())
            except Exception as e:
                return self.send_json(500, {"error": str(e)})
        if path == "/api/users":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            users = load_json(USERS_PATH, {})
            return self.send_json(200, {"users": [
                {"username": u["username"], "role": u["role"], "display_name": u.get("display_name", u["username"]), "permissions": resolve_permissions(u)}
                for u in users.values()
            ]})
        if path == "/api/proxmox/overview":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            pve_url = cfg["proxmox"].get("url", "https://192.168.1.150:8006").rstrip("/")
            try:
                status = pve_request(cfg, f"/nodes/{node}/status")
                qemu = pve_request(cfg, f"/nodes/{node}/qemu") or []
                lxc = pve_request(cfg, f"/nodes/{node}/lxc") or []
                storage = pve_request(cfg, f"/nodes/{node}/storage") or []
                try:
                    services = pve_request(cfg, f"/nodes/{node}/services", silent_error=True) or []
                except Exception:
                    services = []
                now = time.time()
                tot_rx = sum(int(g.get("netin", 0)) for g in qemu + lxc)
                tot_tx = sum(int(g.get("netout", 0)) for g in qemu + lxc)
                if NET_SAMPLE["ts"] > 0 and now > NET_SAMPLE["ts"]:
                    dt = now - NET_SAMPLE["ts"]
                    NET_SAMPLE["rx_mbps"] = max(0.0, round(((tot_rx - NET_SAMPLE["rx"]) / dt) / (1024 * 1024), 2))
                    NET_SAMPLE["tx_mbps"] = max(0.0, round(((tot_tx - NET_SAMPLE["tx"]) / dt) / (1024 * 1024), 2))
                NET_SAMPLE["ts"] = now
                NET_SAMPLE["rx"] = tot_rx
                NET_SAMPLE["tx"] = tot_tx
                for g in qemu:
                    g["type"] = "qemu"
                for g in lxc:
                    g["type"] = "lxc"
                guests = sorted(qemu + lxc, key=lambda x: int(x.get("vmid", 0)))
                return self.send_json(200, {
                    "live": True, "node": node, "pve_url": pve_url, "status": status,
                    "net_rates": {"rx_mbps": NET_SAMPLE["rx_mbps"], "tx_mbps": NET_SAMPLE["tx_mbps"]},
                    "guests": guests, "storage": storage, "services": services
                })
            except Exception as exc:
                return self.send_json(502, {"live": False, "error": str(exc), "node": node, "pve_url": pve_url})
        if path == "/api/proxmox/guest-ip":
            sess = self.require_auth()
            if not sess:
                return
            gtype = qs.get("type", ["qemu"])[0]
            vmid = int(qs.get("vmid", ["0"])[0])
            cfg = load_json(CONFIG_PATH, {})
            return self.send_json(200, get_guest_network_info(cfg, cfg["proxmox"].get("node", "OliversNAS"), gtype, vmid))
        if path == "/api/proxmox/guest-ips":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                qemu = pve_request(cfg, f"/nodes/{node}/qemu") or []
                lxc = pve_request(cfg, f"/nodes/{node}/lxc") or []
                results = {}
                for g in qemu:
                    if g.get("status") == "running":
                        results[str(g["vmid"])] = get_guest_network_info(cfg, node, "qemu", int(g["vmid"]))
                for g in lxc:
                    if g.get("status") == "running":
                        results[str(g["vmid"])] = get_guest_network_info(cfg, node, "lxc", int(g["vmid"]))
                return self.send_json(200, {"ips": results})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/guest-config":
            sess = self.require_auth()
            if not sess:
                return
            gtype = qs.get("type", ["qemu"])[0]
            vmid = int(qs.get("vmid", ["0"])[0])
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                gcfg = pve_request(cfg, f"/nodes/{node}/{gtype}/{vmid}/config") or {}
                return self.send_json(200, {"config": gcfg, "network": get_guest_network_info(cfg, node, gtype, vmid)})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/backups":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                storages = pve_request(cfg, f"/nodes/{node}/storage") or []
                backup_stores = [s["storage"] for s in storages if "backup" in (s.get("content") or "")]
                latest_by_vmid, all_backups = {}, []
                for st in backup_stores:
                    for item in (pve_request(cfg, f"/nodes/{node}/storage/{st}/content?content=backup", silent_error=True) or []):
                        vmid = str(item.get("vmid", ""))
                        ctime = int(item.get("ctime", 0))
                        entry = {"vmid": vmid, "storage": st, "volid": item.get("volid", ""), "size": item.get("size", 0), "ctime": ctime}
                        all_backups.append(entry)
                        if vmid and (vmid not in latest_by_vmid or ctime > latest_by_vmid[vmid]["ctime"]):
                            latest_by_vmid[vmid] = entry
                return self.send_json(200, {"backup_storages": backup_stores, "latest": latest_by_vmid, "all": sorted(all_backups, key=lambda x: x["ctime"], reverse=True)[:40]})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/disks":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            disks, zfs, note = [], [], ""
            try:
                disks = pve_request(cfg, f"/nodes/{node}/disks/list", silent_error=True) or []
            except Exception as exc:
                note = str(exc)
            try:
                zfs = pve_request(cfg, f"/nodes/{node}/disks/zfs", silent_error=True) or []
            except Exception:
                pass
            return self.send_json(200, {"disks": disks, "zfs": zfs, "note": note})
        if path == "/api/proxmox/templates":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                storages = pve_request(cfg, f"/nodes/{node}/storage") or []
                downloaded, template_storages, rootdir_storages = [], [], []
                for s in storages:
                    content = s.get("content") or ""
                    st_name = s["storage"]
                    if "vztmpl" in content:
                        template_storages.append(st_name)
                    if "rootdir" in content:
                        rootdir_storages.append(st_name)
                    if "iso" in content or "vztmpl" in content:
                        for it in (pve_request(cfg, f"/nodes/{node}/storage/{st_name}/content", silent_error=True) or []):
                            if it.get("content") in ("iso", "vztmpl"):
                                downloaded.append({"storage": st_name, "content": it.get("content"), "volid": it.get("volid", ""), "size": it.get("size", 0)})
                catalog = []
                try:
                    for c in (pve_request(cfg, f"/nodes/{node}/aplinfo", silent_error=True) or []):
                        if c.get("type") == "lxc":
                            catalog.append({"template": c.get("template", ""), "package": c.get("package", ""), "version": c.get("version", "")})
                except Exception:
                    pass
                return self.send_json(200, {"downloaded": downloaded, "catalog": catalog[:60], "template_storages": template_storages, "rootdir_storages": rootdir_storages})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/logs":
            sess = self.require_auth("can_view_logs")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            tasks, syslog, syslog_note = [], [], ""
            try:
                tasks = pve_request(cfg, f"/nodes/{node}/tasks?limit=60") or []
            except Exception as exc:
                syslog_note = str(exc)
            try:
                syslog = pve_request(cfg, f"/nodes/{node}/syslog?limit=150") or []
            except Exception as exc:
                syslog_note = str(exc)
            return self.send_json(200, {"node": node, "tasks": tasks, "syslog": syslog, "syslog_note": syslog_note, "app_logs": list(APP_LOGS), "audit_logs": load_json(AUDIT_PATH, [])})
        if path == "/api/proxmox/task-log":
            sess = self.require_auth("can_view_logs")
            if not sess:
                return
            upid = qs.get("upid", [""])[0]
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            enc_upid = urllib.parse.quote(upid, safe="")
            try:
                t_status = pve_request(cfg, f"/nodes/{node}/tasks/{enc_upid}/status") or {}
                t_lines = pve_request(cfg, f"/nodes/{node}/tasks/{enc_upid}/log?limit=250") or []
                return self.send_json(200, {"status": t_status, "log": "\n".join(item.get("t", "") for item in t_lines) or "No output."})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/idrac/telemetry":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            try:
                sys_info = idrac_request(cfg, "/redfish/v1/Systems/System.Embedded.1", silent_error=True)
                thermal = idrac_request(cfg, "/redfish/v1/Chassis/System.Embedded.1/Thermal", silent_error=True)
                power = idrac_request(cfg, "/redfish/v1/Chassis/System.Embedded.1/Power", silent_error=True)
                temps = [{"name": t.get("Name"), "reading": t.get("ReadingCelsius"), "upper": t.get("UpperThresholdCritical")} for t in thermal.get("Temperatures", []) if t.get("ReadingCelsius") is not None]
                fans = [{"name": f.get("Name"), "reading": f.get("Reading"), "units": f.get("ReadingUnits", "RPM")} for f in thermal.get("Fans", []) if f.get("Reading") is not None]
                psus = [{"name": p.get("Name", "PSU"), "status": p.get("Status", {}).get("Health", "OK"), "watts": p.get("LastPowerOutputWatts", 0)} for p in power.get("PowerSupplies", [])]
                pc = power.get("PowerControl", [])
                watts = pc[0].get("PowerConsumedWatts", 0) if pc else 0
                return self.send_json(200, {
                    "live": True, "model": sys_info.get("Model", "Dell PowerEdge"), "service_tag": sys_info.get("SKU", "N/A"),
                    "bios": sys_info.get("BiosVersion", "N/A"), "power_state": sys_info.get("PowerState", "On"),
                    "indicator_led": sys_info.get("IndicatorLED", "Off"), "health": sys_info.get("Status", {}).get("Health", "OK"),
                    "watts": watts, "temperatures": temps[:8], "fans": fans[:8], "psus": psus, "sel": []
                })
            except Exception as exc:
                return self.send_json(200, {"live": False, "error": str(exc), "model": "Dell PowerEdge", "service_tag": "N/A", "bios": "N/A", "power_state": "Unknown", "indicator_led": "Off", "health": "Offline", "watts": 0, "temperatures": [], "fans": [], "psus": [], "sel": []})
        if path == "/api/updates/status":
            sess = self.require_auth()
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                ver_info = pve_request(cfg, f"/nodes/{node}/version") or {}
                pkgs = pve_request(cfg, f"/nodes/{node}/apt/update") or []
                repos = pve_request(cfg, f"/nodes/{node}/apt/repositories") or {}
                enterprise_enabled = any("enterprise.proxmox.com" in " ".join(r.get("URIs", [])) and r.get("Enabled") for f_e in repos.get("files", []) for r in f_e.get("repositories", []))
                lines = [f"{p.get('Package')} ({p.get('OldVersion', '?')} -> {p.get('Version', '?')})" for p in pkgs]
                return self.send_json(200, {"pveversion": f"pve-manager/{ver_info.get('version', '9.3.1')}", "upgradable_count": len(lines), "packages": lines[:80], "enterprise_repo_enabled": enterprise_enabled})
            except Exception as exc:
                return self.send_json(200, {"pveversion": "pve-manager/9.3.1", "upgradable_count": 0, "packages": [str(exc)], "enterprise_repo_enabled": False})
        return super().do_GET()

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        body = self.read_body()
        if path == "/api/auth/login":
            username = body.get("username", "").strip()
            user = load_json(USERS_PATH, {}).get(username)
            if not user or not verify_password(body.get("password", ""), user):
                return self.send_json(401, {"error": "Invalid username or password"})
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = {"username": user["username"], "role": user["role"], "display_name": user.get("display_name", user["username"]), "permissions": resolve_permissions(user), "expires": time.time() + 86400}
            record_audit(username, "Login", "ProxMock Session")
            return self.send_json(200, {"token": token, "user": SESSIONS[token]})
        if path == "/api/auth/logout":
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                SESSIONS.pop(auth[7:].strip(), None)
            return self.send_json(200, {"ok": True})
        if path == "/api/config":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            for sec in ("proxmox", "idrac", "backend", "ui", "alerts"):
                if isinstance(body.get(sec), dict):
                    cfg.setdefault(sec, {}).update(body[sec])
            if isinstance(body.get("bookmarks"), list):
                cfg["bookmarks"] = body["bookmarks"]
            if isinstance(body.get("wol_devices"), list):
                cfg["wol_devices"] = body["wol_devices"]
            save_json(CONFIG_PATH, cfg)
        if path == "/api/profile":
            sess = self.require_auth()
            if not sess:
                return
            users = load_json(USERS_PATH, {})
            uname = sess["username"]
            u = users.get(uname)
            if not u:
                return self.send_json(404, {"error": "User record not found"})
            if "display_name" in body:
                dn = str(body.get("display_name") or "").strip()
                if dn:
                    u["display_name"] = dn
                    sess["display_name"] = dn
            if "avatar_color" in body:
                col = str(body.get("avatar_color") or "").strip()
                if col.startswith("#") and len(col) in (4, 7):
                    u["avatar_color"] = col
            if "avatar_initials" in body:
                ini = str(body.get("avatar_initials") or "").strip().upper()[:2]
                u["avatar_initials"] = ini
            new_pw = str(body.get("new_password") or "")
            if new_pw:
                cur_pw = str(body.get("current_password") or "")
                if not verify_password(cur_pw, u):
                    return self.send_json(400, {"error": "Current password is incorrect"})
                if len(new_pw) < 4:
                    return self.send_json(400, {"error": "New password must be at least 4 characters"})
                creds = hash_password(new_pw)
                if isinstance(creds, dict):
                    u.update(creds)
                else:
                    u["password"] = creds
                record_audit(uname, "Password Changed", "Self-Service Account")
            save_json(USERS_PATH, users)
            record_audit(uname, "Profile Updated", u.get("display_name", uname))
            return self.send_json(200, {
                "ok": True,
                "username": uname,
                "display_name": u.get("display_name", uname),
                "role": u.get("role", sess.get("role", "Viewer")),
                "avatar_color": u.get("avatar_color", "#38bdf8"),
                "avatar_initials": u.get("avatar_initials", "")
            })
        if path == "/api/pve/snapshots":
            sess = self.require_auth("can_manage_guests")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = body.get("node") or cfg.get("proxmox", {}).get("node", "OliversNAS")
            gtype = body.get("type", "lxc")
            vmid = str(body.get("vmid", "")).strip()
            action = body.get("action", "create")
            snapname = str(body.get("snapname", "")).strip()
            if not vmid or not snapname:
                return self.send_json(400, {"error": "vmid and snapname are required"})
            try:
                if action == "rollback":
                    res = pve_request(cfg, f"/nodes/{node}/{gtype}/{vmid}/snapshot/{snapname}/rollback", method="POST")
                else:
                    res = pve_request(cfg, f"/nodes/{node}/{gtype}/{vmid}/snapshot", method="POST", data={"snapname": snapname, "description": body.get("description", "Created via ProxMock Nexus v2.0")})
                record_audit(sess["username"], f"Snapshot {action}", f"{gtype}/{vmid} ({snapname})")
                return self.send_json(200, {"ok": True, "result": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/pve/backup":
            sess = self.require_auth("can_manage_guests")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = body.get("node") or cfg.get("proxmox", {}).get("node", "OliversNAS")
            vmid = str(body.get("vmid", "")).strip()
            storage = body.get("storage", "local")
            if not vmid:
                return self.send_json(400, {"error": "vmid is required"})
            try:
                upid = pve_request(cfg, f"/nodes/{node}/vzdump", method="POST", data={"vmid": vmid, "storage": storage, "mode": body.get("mode", "snapshot"), "compress": body.get("compress", "zstd")})
                record_audit(sess["username"], "Triggered Backup", f"Guest {vmid} -> {storage}")
                return self.send_json(200, {"ok": True, "upid": upid})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/pve/bulk-power":
            sess = self.require_auth("can_manage_guests")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = body.get("node") or cfg.get("proxmox", {}).get("node", "OliversNAS")
            action = body.get("action", "start")
            targets = body.get("targets", [])
            if action not in ("start", "stop", "reboot", "shutdown") or not isinstance(targets, list) or not targets:
                return self.send_json(400, {"error": "Valid action and non-empty targets list required"})
            results = []
            for t in targets:
                gtype = t.get("type", "lxc")
                vmid = str(t.get("vmid", "")).strip()
                if not vmid:
                    continue
                try:
                    upid = pve_request(cfg, f"/nodes/{node}/{gtype}/{vmid}/status/{action}", method="POST")
                    results.append({"vmid": vmid, "ok": True, "upid": upid})
                except Exception as exc:
                    results.append({"vmid": vmid, "ok": False, "error": str(exc)})
            record_audit(sess["username"], f"Bulk {action}", f"{len(results)} guest(s)")
            return self.send_json(200, {"ok": True, "results": results})
        if path == "/api/idrac/thermal":
            sess = self.require_auth("can_control_idrac")
            if not sess:
                return
            profile = body.get("profile", "Default")
            try:
                res = idrac_request(load_json(CONFIG_PATH, {}), "/redfish/v1/Managers/iDRAC.Embedded.1/Attributes", method="PATCH", payload={"Attributes": {"ThermalProfile.1.ThermalProfile": profile}})
                record_audit(sess["username"], "iDRAC Thermal Profile", profile)
                return self.send_json(200, {"ok": True, "response": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/idrac/boot":
            sess = self.require_auth("can_control_idrac")
            if not sess:
                return
            target = body.get("boot_target", "None")
            try:
                res = idrac_request(load_json(CONFIG_PATH, {}), "/redfish/v1/Systems/System.Embedded.1", method="PATCH", payload={"Boot": {"BootSourceOverrideTarget": target, "BootSourceOverrideEnabled": "Once" if target != "None" else "Disabled"}})
                record_audit(sess["username"], "iDRAC Next Boot", target)
                return self.send_json(200, {"ok": True, "response": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/alerts/test":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            url = (body.get("webhook_url") or cfg.get("alerts", {}).get("webhook_url") or "").strip()
            if not url:
                return self.send_json(400, {"error": "No webhook URL configured"})
            try:
                import urllib.request, json as _json
                payload = _json.dumps({"content": "ProxMock Nexus v2.0.0 test alert triggered!", "text": "ProxMock Nexus v2.0.0 test alert triggered!"}).encode("utf-8")
                req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "ProxMock-Nexus/2.0.0"}, method="POST")
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return self.send_json(200, {"ok": True, "status": resp.status})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/update/apply":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            try:
                return self.send_json(200, apply_github_update())
            except Exception as e:
                return self.send_json(500, {"error": str(e)})
            return self.send_json(200, {"ok": True, "config": cfg})
        if path == "/api/alerts/test":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            ok = send_webhook_alert(load_json(CONFIG_PATH, {}), "ProxMock Test Alert", f"Triggered by **{sess['username']}**.", "info")
            return self.send_json(200, {"ok": True}) if ok else self.send_json(400, {"error": "Webhook failed or URL empty"})
        if path == "/api/users":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            username = re.sub(r"[^a-zA-Z0-9_.-]", "", body.get("username", ""))
            password = body.get("password", "")
            role = body.get("role", "Operator")
            if not username or len(password) < 4:
                return self.send_json(400, {"error": "Username and 4+ char password required"})
            users = load_json(USERS_PATH, {})
            creds = hash_password(password)
            users[username] = {"username": username, "role": role, "display_name": username, "permissions": resolve_permissions({"role": role, "permissions": body.get("permissions", {})}), "salt": creds["salt"], "hash": creds["hash"]}
            save_json(USERS_PATH, users)
            return self.send_json(200, {"ok": True})
        if path == "/api/users/permissions":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            target = body.get("username", "")
            users = load_json(USERS_PATH, {})
            if target in users and target != "admin":
                users[target]["role"] = body.get("role", users[target]["role"])
                users[target]["permissions"] = resolve_permissions({"role": users[target]["role"], "permissions": body.get("permissions", {})})
                save_json(USERS_PATH, users)
            return self.send_json(200, {"ok": True})
        if path == "/api/users/delete":
            sess = self.require_auth("can_manage_settings")
            if not sess:
                return
            target = body.get("username", "")
            if target not in ("admin", sess["username"]):
                users = load_json(USERS_PATH, {})
                users.pop(target, None)
                save_json(USERS_PATH, users)
            return self.send_json(200, {"ok": True})
        if path == "/api/users/password":
            sess = self.require_auth()
            if not sess:
                return
            target = body.get("username", sess["username"])
            if target != sess["username"] and not sess.get("permissions", {}).get("can_manage_settings"):
                return self.send_json(403, {"error": "Permission denied"})
            new_pw = body.get("new_password", "")
            if len(new_pw) < 4:
                return self.send_json(400, {"error": "Password too short"})
            users = load_json(USERS_PATH, {})
            if target in users:
                creds = hash_password(new_pw)
                users[target]["salt"] = creds["salt"]
                users[target]["hash"] = creds["hash"]
                save_json(USERS_PATH, users)
            return self.send_json(200, {"ok": True})
        if path == "/api/proxmox/termproxy":
            sess = self.require_auth("can_open_console")
            if not sess:
                return
            ttype = body.get("type", "node")
            vmid = int(body.get("vmid", 0))
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                ep = f"/nodes/{node}/lxc/{vmid}/termproxy" if (ttype == "lxc" and vmid > 0) else f"/nodes/{node}/termproxy"
                res = pve_request(cfg, ep, method="POST") or {}
                term_user = res.get("user") or cfg["proxmox"].get("token_id", "root@pam")
                ws_token = secrets.token_urlsafe(24)
                WS_TICKETS[ws_token] = {"node": node, "port": res["port"], "ticket": res["ticket"], "user": term_user, "expires": time.time() + 45}
                return self.send_json(200, {"ok": True, "ws_token": ws_token, "user": term_user, "ticket": res["ticket"]})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/wol":
            sess = self.require_auth("can_power_host")
            if not sess:
                return
            try:
                send_wol_packet(body.get("mac", ""))
                return self.send_json(200, {"ok": True})
            except Exception as exc:
                return self.send_json(400, {"error": str(exc)})
        if path == "/api/proxmox/backup":
            sess = self.require_auth("can_manage_backups")
            if not sess:
                return
            vmid = int(body.get("vmid", 0))
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                storages = pve_request(cfg, f"/nodes/{node}/storage") or []
                b_stores = [s["storage"] for s in storages if "backup" in (s.get("content") or "")]
                if not b_stores:
                    return self.send_json(400, {"error": "No backup storage configured"})
                upid = pve_request(cfg, f"/nodes/{node}/vzdump", method="POST", data={"vmid": vmid, "storage": b_stores[0], "mode": "snapshot", "compress": "zstd"})
                return self.send_json(200, {"ok": True, "storage": b_stores[0], "upid": upid})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/templates/download":
            sess = self.require_auth("can_create_guests")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                upid = pve_request(cfg, f"/nodes/{node}/aplinfo", method="POST", data={"storage": body.get("storage", ""), "template": body.get("template", "")})
                return self.send_json(200, {"ok": True, "upid": upid})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/lxc/create":
            sess = self.require_auth("can_create_guests")
            if not sess:
                return
            vmid = int(body.get("vmid", 0))
            hostname = re.sub(r"[^a-zA-Z0-9-]", "", body.get("hostname", ""))
            ostemplate = body.get("ostemplate", "").strip()
            storage = body.get("storage", "local-lvm").strip()
            password = body.get("password", "")
            ip_cidr = body.get("ip", "dhcp").strip() or "dhcp"
            gw = body.get("gw", "").strip()
            net0 = f"name=eth0,bridge=vmbr0,ip={ip_cidr}" + (f",gw={gw}" if ip_cidr != "dhcp" and gw else "")
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                upid = pve_request(cfg, f"/nodes/{node}/lxc", method="POST", data={
                    "vmid": vmid, "hostname": hostname, "ostemplate": ostemplate, "storage": storage,
                    "rootfs": f"{storage}:8", "cores": max(1, int(body.get("cores", 1))),
                    "memory": max(128, int(body.get("memory", 512))), "swap": 512, "password": password,
                    "net0": net0, "unprivileged": 1, "start": 1 if body.get("start", True) else 0
                })
                return self.send_json(200, {"ok": True, "upid": upid})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/node-power":
            sess = self.require_auth("can_power_host")
            if not sess:
                return
            cmd = body.get("command", "")
            if cmd not in ("reboot", "shutdown"):
                return self.send_json(400, {"error": "Invalid command"})
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                res = pve_request(cfg, f"/nodes/{node}/status", method="POST", data={"command": cmd})
                return self.send_json(200, {"ok": True, "result": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/service":
            sess = self.require_auth("can_power_host")
            if not sess:
                return
            svc = re.sub(r"[^a-zA-Z0-9_.-]", "", body.get("service", ""))
            act = body.get("action", "restart")
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                res = pve_request(cfg, f"/nodes/{node}/services/{svc}/{act}", method="POST")
                return self.send_json(200, {"ok": True, "upid": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/action":
            sess = self.require_auth("can_power_guests")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            gtype = body.get("type", "qemu")
            vmid = int(body.get("vmid", 0))
            action = body.get("action", "")
            if action in ("stop", "shutdown", "reboot", "reset"):
                INTENTIONAL_STOPS[vmid] = time.time()
            try:
                res = pve_request(cfg, f"/nodes/{node}/{gtype}/{vmid}/status/{action}", method="POST")
                return self.send_json(200, {"ok": True, "upid": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/proxmox/guest-config":
            sess = self.require_auth("can_edit_guests")
            if not sess:
                return
            gtype = body.get("type", "qemu")
            vmid = int(body.get("vmid", 0))
            payload = {}
            if "cores" in body:
                payload["cores"] = int(body["cores"])
            if "memory" in body:
                payload["memory"] = int(body["memory"])
            if gtype == "lxc" and "swap" in body:
                payload["swap"] = int(body["swap"])
            if "onboot" in body:
                payload["onboot"] = 1 if body["onboot"] else 0
            if "protection" in body:
                payload["protection"] = 1 if body["protection"] else 0
            if "description" in body:
                payload["description"] = str(body["description"])
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                pve_request(cfg, f"/nodes/{node}/{gtype}/{vmid}/config", method="PUT", data=payload)
                return self.send_json(200, {"ok": True})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/updates/fix-repos":
            sess = self.require_auth("can_manage_updates")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            actions = []
            try:
                repos = pve_request(cfg, f"/nodes/{node}/apt/repositories") or {}
                for f_e in repos.get("files", []):
                    for idx, r in enumerate(f_e.get("repositories", [])):
                        if "enterprise.proxmox.com" in " ".join(r.get("URIs", [])) and r.get("Enabled"):
                            pve_request(cfg, f"/nodes/{node}/apt/repositories", method="POST", data={"path": f_e.get("path", ""), "index": idx, "enabled": 0})
                            actions.append(f"Disabled enterprise repo in {f_e.get('path', '')}")
                pve_request(cfg, f"/nodes/{node}/apt/repositories", method="PUT", data={"handle": "no-subscription"})
                actions.append("Enabled pve-no-subscription repository")
                upid = pve_request(cfg, f"/nodes/{node}/apt/update", method="POST")
                return self.send_json(200, {"ok": True, "actions": actions, "output": f"Updated repos & started APT refresh (UPID: {upid})."})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/updates/run":
            sess = self.require_auth("can_manage_updates")
            if not sess:
                return
            cfg = load_json(CONFIG_PATH, {})
            node = cfg["proxmox"].get("node", "OliversNAS")
            try:
                upid = pve_request(cfg, f"/nodes/{node}/apt/update", method="POST")
                return self.send_json(200, {"ok": True, "output": f"APT refresh triggered on {node} (UPID: {upid})."})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/idrac/power":
            sess = self.require_auth("can_control_idrac")
            if not sess:
                return
            try:
                res = idrac_request(load_json(CONFIG_PATH, {}), "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset", method="POST", payload={"ResetType": body.get("reset_type", "")})
                return self.send_json(200, {"ok": True, "response": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        if path == "/api/idrac/led":
            sess = self.require_auth("can_control_idrac")
            if not sess:
                return
            try:
                res = idrac_request(load_json(CONFIG_PATH, {}), "/redfish/v1/Systems/System.Embedded.1", method="PATCH", payload={"IndicatorLED": body.get("state", "Blinking")})
                return self.send_json(200, {"ok": True, "response": res})
            except Exception as exc:
                return self.send_json(500, {"error": str(exc)})
        self.send_json(404, {"error": "Endpoint not found"})


if __name__ == "__main__":
    ensure_users()
    log_event("INFO", "System", "ProxMock Nexus server initialized")
    threading.Thread(target=background_alert_loop, daemon=True).start()
    cfg = load_json(CONFIG_PATH, {})
    port = int(os.environ.get("PROXMOCK_PORT", cfg.get("backend", {}).get("port", 3080)))
    server = ThreadedHTTPServer(("0.0.0.0", port), ProxMockHandler)
    print(f"ProxMock Nexus running on http://0.0.0.0:{port}")
    server.serve_forever()
