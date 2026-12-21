#!/usr/bin/env python3
"""Small, dependency-free WireGuard-to-SOCKS5 web panel."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import stat
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo

import panel
from panel import e, page, size as format_bytes
from monitoring import (BackupScheduler, MeteredProxy, Monitor, UsageStore, telegram_answer_callback,
                        telegram_send, telegram_send_document, telegram_set_commands, telegram_updates)


DATA = Path(os.environ.get("DATA_DIR", "/data"))
DB = DATA / "panel.sqlite3"
WG_FILE = DATA / "wireguard.conf"
PROXY_FILE = DATA / "wireproxy.conf"
BACKUP_WG_FILE = DATA / "wireguard-backup.conf"
ADMIN_MARKER = DATA / ".admin-initialized"
INITIAL_PASSWORD_FILE = DATA / "initial-admin-password"
MAX_BODY = 96 * 1024
MAX_RESTORE_BODY = 32 * 1024 * 1024
SESSION_TTL = 12 * 60 * 60
WORKER: subprocess.Popen | None = None
WORKER_LOCK = threading.RLock()
# Serialize profile changes through verification and persistence. Slow background
# probes release this lock and must recheck the generation before acting.
LIFECYCLE_LOCK = threading.RLock()
CHECK_LOCK = threading.Lock()
PANEL_READ_LOCK = threading.RLock()
TELEGRAM_LOCK = threading.RLock()
WORKER_GENERATION = 0
LIVE_TESTS = {}
EXIT_IP_REFRESH = threading.Event()
LOGIN_LOCK = threading.Lock()
GATEWAY: MeteredProxy | None = None
USAGE: UsageStore | None = None
MONITOR: Monitor | None = None
BACKUP_SCHEDULER: BackupScheduler | None = None
TELEGRAM_THREAD: threading.Thread | None = None
TELEGRAM_STOP = threading.Event()
WORKER_STARTED = 0.0
ALERT_STATE: dict[str, bool] = {}
MONITOR_FAILURES = 0
FLASH: dict[str, tuple[str, str, float]] = {}
FLASH_LOCK = threading.Lock()


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc, tb):
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB, timeout=10, factory=ClosingConnection)
    conn.row_factory = sqlite3.Row
    return conn


def atomic_write(path: Path, value: str | bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".new-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        if isinstance(value, bytes):
            stream_context = os.fdopen(fd, "wb")
        else:
            stream_context = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        with stream_context as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
        os.chmod(path, mode)
    except Exception:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(temp_name)
        raise


def init_store() -> None:
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DATA, 0o700)
    conn = db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, digest BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS form_nonces (
                nonce TEXT PRIMARY KEY, purpose TEXT NOT NULL, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY, value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS config_meta (
                id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL,
                endpoint TEXT NOT NULL, allowed_ips TEXT NOT NULL,
                updated_at TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                ip TEXT PRIMARY KEY, count INTEGER NOT NULL, window_start INTEGER NOT NULL,
                blocked_until INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS configurations (
                role TEXT PRIMARY KEY CHECK(role IN ('primary','backup')),
                name TEXT NOT NULL, endpoint TEXT NOT NULL, allowed_ips TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS backup_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, endpoint TEXT NOT NULL,
                allowed_ips TEXT NOT NULL, updated_at TEXT NOT NULL,
                connected INTEGER NOT NULL DEFAULT 0, exit_ip TEXT NOT NULL DEFAULT '',
                checked_at TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS daily_usage (
                day TEXT NOT NULL, client_ip TEXT NOT NULL, bytes_up INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0, connections INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(day,client_ip)
            );
            CREATE TABLE IF NOT EXISTS configuration_health (
                role TEXT PRIMARY KEY CHECK(role IN ('primary','backup')),
                connected INTEGER NOT NULL DEFAULT 0, exit_ip TEXT NOT NULL DEFAULT '',
                checked_at TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT ''
            );
        """)
        defaults = {
            "proxy_bind": "127.0.0.1", "proxy_port": "1080",
            "proxy_user": "wgproxy", "proxy_password": secrets.token_urlsafe(24),
            "test_ip": "1.1.1.1", "test_port": "443",
            "proxy_allow_ips": "127.0.0.1/32,::1/128", "active_role": "primary",
            "telegram_token": "", "telegram_chat_id": "", "monitor_enabled": "1",
            "check_interval_minutes": "5", "restart_interval_hours": "12", "backup_interval_days": "2",
        }
        for key, value in defaults.items():
            conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (key, value))
        if BACKUP_WG_FILE.exists() and not conn.execute("SELECT 1 FROM backup_profiles LIMIT 1").fetchone():
            legacy = conn.execute("SELECT name,endpoint,allowed_ips,updated_at FROM configurations WHERE role='backup'").fetchone()
            if legacy:
                conn.execute("INSERT INTO backup_profiles(id,name,endpoint,allowed_ips,updated_at) VALUES(1,?,?,?,?)",
                             (legacy["name"], legacy["endpoint"], legacy["allowed_ips"], legacy["updated_at"]))
                os.replace(BACKUP_WG_FILE, DATA / "wireguard-backup-1.conf")
                conn.execute("UPDATE settings SET value='backup_1' WHERE key='active_role' AND value='backup'")
        conn.execute("DELETE FROM daily_usage WHERE day < date('now','-89 day')")
        conn.commit()
        old = conn.execute("SELECT name,endpoint,allowed_ips,updated_at FROM config_meta WHERE id=1").fetchone()
        if old and WG_FILE.exists():
            conn.execute("INSERT OR IGNORE INTO configurations(role,name,endpoint,allowed_ips,updated_at) VALUES('primary',?,?,?,?)",
                         (old["name"], old["endpoint"], old["allowed_ips"], old["updated_at"]))
        conn.commit()
        admin = conn.execute("SELECT id FROM admins LIMIT 1").fetchone()
        if admin is None:
            if not INITIAL_PASSWORD_FILE.exists():
                raise RuntimeError("Administrator password is missing. Run install.sh to initialize the panel.")
            initial_password = INITIAL_PASSWORD_FILE.read_text(encoding="utf-8").strip()
            if len(initial_password) < 20:
                raise RuntimeError("Generated administrator password is invalid. Re-run install.sh.")
            salt, digest = hash_password(initial_password)
            conn.execute("INSERT INTO admins(id,salt,digest) VALUES(1,?,?)", (salt, digest))
            conn.commit()
            atomic_write(ADMIN_MARKER, "initialized\n", 0o600)
            with contextlib.suppress(OSError):
                INITIAL_PASSWORD_FILE.unlink()
        else:
            if not ADMIN_MARKER.exists():
                atomic_write(ADMIN_MARKER, "initialized\n", 0o600)
            with contextlib.suppress(OSError):
                INITIAL_PASSWORD_FILE.unlink()
    finally:
        conn.close()
    if DB.exists():
        os.chmod(DB, 0o600)


def settings() -> dict[str, str]:
    with db() as conn:
        return {row["key"]: row["value"] for row in conn.execute("SELECT key,value FROM settings")}


def save_settings(values: dict[str, str]) -> None:
    with db() as conn:
        conn.executemany("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         values.items())
        conn.commit()


def configured() -> bool:
    with db() as conn:
        return conn.execute("SELECT 1 FROM admins LIMIT 1").fetchone() is not None


def create_nonce(purpose: str) -> str:
    nonce = secrets.token_urlsafe(24)
    with db() as conn:
        conn.execute("DELETE FROM form_nonces WHERE expires < ?", (int(time.time()),))
        conn.execute("INSERT INTO form_nonces(nonce,purpose,expires) VALUES(?,?,?)",
                     (hashlib.sha256(nonce.encode()).hexdigest(), purpose, int(time.time()) + 600))
        conn.commit()
    return nonce


def consume_nonce(purpose: str, nonce: str) -> bool:
    if not nonce or len(nonce) > 128:
        return False
    nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
    with db() as conn:
        row = conn.execute("SELECT expires FROM form_nonces WHERE nonce=? AND purpose=?", (nonce_hash, purpose)).fetchone()
        if not row or row["expires"] <= int(time.time()):
            conn.execute("DELETE FROM form_nonces WHERE nonce=?", (nonce_hash,))
            conn.commit()
            return False
        conn.execute("DELETE FROM form_nonces WHERE nonce=?", (nonce_hash,))
        conn.commit()
        return True


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or secrets.token_bytes(16)
    return salt, hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def check_password(password: str) -> bool:
    with db() as conn:
        row = conn.execute("SELECT salt,digest FROM admins WHERE id=1").fetchone()
    if not row:
        return False
    _, digest = hash_password(password, row["salt"])
    return secrets.compare_digest(digest, row["digest"])


def cookie_value(handler: BaseHTTPRequestHandler, name: str) -> str:
    raw = handler.headers.get("Cookie", "")
    for part in raw.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key == name:
            return value
    return ""


def session(handler: BaseHTTPRequestHandler) -> tuple[str, str] | None:
    token = cookie_value(handler, "wgpanel_session")
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as conn:
        row = conn.execute("SELECT csrf,expires FROM sessions WHERE token_hash=?", (token_hash,)).fetchone()
        if row and row["expires"] > int(time.time()):
            return token_hash, row["csrf"]
        if row:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            conn.commit()
    return None


def validate_origin(handler: BaseHTTPRequestHandler) -> bool:
    origin = handler.headers.get("Origin")
    if not origin:
        return True
    parsed = urllib.parse.urlparse(origin)
    host = handler.headers.get("Host", "").split(":", 1)[0].lower()
    return parsed.hostname is not None and parsed.hostname.lower() == host


def authenticate(ip: str, password: str) -> bool:
    # Serialize the check and update without holding a SQLite write lock during scrypt.
    with LOGIN_LOCK:
        return _authenticate_locked(ip, password)


def _authenticate_locked(ip: str, password: str) -> bool:
    now = int(time.time())
    with db() as conn:
        row = conn.execute("SELECT count,window_start,blocked_until FROM login_attempts WHERE ip=?", (ip,)).fetchone()
        if row and row["blocked_until"] > now:
            return False
        success = check_password(password)
        if success:
            conn.execute("DELETE FROM login_attempts WHERE ip=?", (ip,))
        elif not row or now - row["window_start"] > 900:
            conn.execute("INSERT OR REPLACE INTO login_attempts(ip,count,window_start,blocked_until) VALUES(?,?,?,0)", (ip, 1, now))
        else:
            count = row["count"] + 1
            block = now + 900 if count >= 5 else 0
            conn.execute("UPDATE login_attempts SET count=?,blocked_until=? WHERE ip=?", (count, block, ip))
        conn.commit()
    return success


def validate_key(value: str, label: str) -> str:
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"کلید {label} باید Base64 معتبر باشد.") from exc
    if len(decoded) != 32:
        raise ValueError(f"طول کلید {label} معتبر نیست.")
    return value


def parse_endpoint(value: str) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, sep, port_text = value[1:].partition("]:")
        if not sep:
            raise ValueError("قالب Endpoint معتبر نیست.")
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep:
            raise ValueError("Endpoint باید host:port باشد.")
    if not host or any(ch.isspace() for ch in host) or any(ch in host for ch in "\r\n/\\"):
        raise ValueError("نام میزبان Endpoint معتبر نیست.")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("پورت Endpoint معتبر نیست.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("پورت Endpoint باید بین 1 تا 65535 باشد.")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9.-]+", host) or ".." in host:
            raise ValueError("نام میزبان Endpoint معتبر نیست.")
    return host, port


WG_ALLOWED = {
    "interface": {"privatekey", "address", "dns", "mtu"},
    "peer": {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"},
}


def parse_wireguard(text: str) -> dict:
    if not text.strip() or len(text.encode("utf-8")) > 64 * 1024:
        raise ValueError("فایل کانفیگ خالی است یا از ۶۴ کیلوبایت بزرگ‌تر است.")
    sections: list[tuple[str, dict[str, str]]] = []
    current: dict[str, str] | None = None
    for line_no, original in enumerate(text.splitlines(), 1):
        line = original.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name not in ("interface", "peer"):
                raise ValueError(f"بخش ناشناخته در خط {line_no}: {name}")
            if name == "interface" and any(s[0] == "interface" for s in sections):
                raise ValueError("فقط یک بخش [Interface] مجاز است.")
            current = {}
            sections.append((name, current))
            continue
        if current is None or "=" not in line:
            raise ValueError(f"ساختار فایل در خط {line_no} معتبر نیست.")
        key, value = (part.strip() for part in line.split("=", 1))
        value = re.split(r"\s+[;#]", value, maxsplit=1)[0].strip()
        key = key.lower()
        section = sections[-1][0]
        if key not in WG_ALLOWED[section]:
            raise ValueError(f"گزینهٔ {key} پشتیبانی نمی‌شود. دستورهای hook یا routing سیستم پذیرفته نمی‌شوند.")
        if key in current:
            raise ValueError(f"گزینهٔ تکراری در خط {line_no}: {key}")
        if not value or any(c in value for c in "\r\n\x00"):
            raise ValueError(f"مقدار خط {line_no} خالی یا نامعتبر است.")
        current[key] = value
    interfaces = [s for n, s in sections if n == "interface"]
    peers = [s for n, s in sections if n == "peer"]
    if len(interfaces) != 1 or not peers:
        raise ValueError("فایل باید دقیقاً یک [Interface] و حداقل یک [Peer] داشته باشد.")
    interface = interfaces[0]
    if "privatekey" not in interface or "address" not in interface:
        raise ValueError("[Interface] باید PrivateKey و Address داشته باشد.")
    validate_key(interface["privatekey"], "PrivateKey")
    addresses = [p.strip() for p in interface["address"].split(",")]
    for address in addresses:
        try:
            ipaddress.ip_interface(address)
        except ValueError as exc:
            raise ValueError("مقدار Address معتبر نیست.") from exc
    if "dns" in interface:
        for addr in interface["dns"].split(","):
            try:
                ipaddress.ip_address(addr.strip())
            except ValueError as exc:
                raise ValueError("این پنل در نسخهٔ فعلی فقط DNS مبتنی بر IP را می‌پذیرد.") from exc
    if "mtu" in interface and (not interface["mtu"].isdigit() or not 576 <= int(interface["mtu"]) <= 9000):
        raise ValueError("MTU باید بین 576 و 9000 باشد.")
    summary_peers = []
    for peer in peers:
        for required in ("publickey", "endpoint", "allowedips"):
            if required not in peer:
                raise ValueError(f"هر [Peer] باید {required} داشته باشد.")
        validate_key(peer["publickey"], "PublicKey")
        if "presharedkey" in peer:
            validate_key(peer["presharedkey"], "PresharedKey")
        parse_endpoint(peer["endpoint"])
        nets = []
        for value in peer["allowedips"].split(","):
            try:
                nets.append(str(ipaddress.ip_network(value.strip(), strict=False)))
            except ValueError as exc:
                raise ValueError("AllowedIPs شامل یک شبکهٔ نامعتبر است.") from exc
        if "persistentkeepalive" in peer and (not peer["persistentkeepalive"].isdigit() or int(peer["persistentkeepalive"]) > 65535):
            raise ValueError("PersistentKeepalive معتبر نیست.")
        summary_peers.append({**peer, "allowedips": ", ".join(nets)})
    return {"interface": interface, "peers": summary_peers}


def editor_text(raw: str) -> str:
    """Keep secrets out of HTML, including repeated copies in comments."""
    parsed = parse_wireguard(raw)
    raw = raw.replace(parsed["interface"]["privatekey"], "<keep-private-key>")
    for index, peer in enumerate(parsed["peers"]):
        if "presharedkey" in peer:
            raw = raw.replace(peer["presharedkey"], f"<keep-preshared-key-{index}>")
    return raw


def resolve_editor_keys(text: str, original: str) -> str:
    if "<keep-" not in text:
        return text
    parsed = parse_wireguard(original)

    def substitute(match: re.Match) -> str:
        field, slot = match.group(2).lower(), match.group(3)
        if field == "privatekey" and slot == "private-key":
            return match.group(1) + parsed["interface"]["privatekey"]
        if field == "presharedkey" and slot.startswith("preshared-key-"):
            index = int(slot.rsplit("-", 1)[1])
            if index < len(parsed["peers"]) and "presharedkey" in parsed["peers"][index]:
                return match.group(1) + parsed["peers"][index]["presharedkey"]
        raise ValueError("عبارت جایگزین کلید معتبر نیست.")

    return re.sub(r"^([ \t]*(privatekey|presharedkey)[ \t]*=[ \t]*)<keep-(private-key|preshared-key-[0-9]+)>",
                  substitute, text, flags=re.MULTILINE | re.IGNORECASE)


def test_target_allowed(parsed: dict, ip_text: str) -> bool:
    try:
        target = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    for peer in parsed["peers"]:
        for item in peer["allowedips"].split(","):
            if target.version == ipaddress.ip_network(item.strip(), strict=False).version and target in ipaddress.ip_network(item.strip(), strict=False):
                return True
    return False


def proxy_config(parsed: dict, cfg: dict[str, str], bind: str | None = None, port: int | None = None) -> str:
    out = ["[Interface]"]
    order = ("address", "privatekey", "dns", "mtu")
    labels = {"privatekey": "PrivateKey", "presharedkey": "PresharedKey", "publickey": "PublicKey",
              "allowedips": "AllowedIPs", "persistentkeepalive": "PersistentKeepalive", "address": "Address",
              "dns": "DNS", "mtu": "MTU", "endpoint": "Endpoint"}
    for key in order:
        if key in parsed["interface"]:
            out.append(f"{labels[key]} = {parsed['interface'][key]}")
    for peer in parsed["peers"]:
        out.extend(["", "[Peer]"])
        for key in ("publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"):
            if key in peer:
                out.append(f"{labels[key]} = {peer[key]}")
        if "persistentkeepalive" not in peer:
            out.append("PersistentKeepalive = 25")
    listener = bind or cfg["proxy_bind"]
    try:
        if ipaddress.ip_address(listener).version == 6:
            listener = f"[{listener}]"
    except ValueError:
        pass
    # Prefer IPv4 when resolving SOCKS destinations. WireGuard configs can
    # advertise an IPv6 address even when the remote peer does not provide a
    # usable IPv6 route; wireproxy's automatic family selection may then pick
    # AAAA records and leave otherwise reachable sites hanging.
    out.extend(["", "[Resolve]", "ResolveStrategy = ipv4",
                "", "[Socks5]", f"BindAddress = {listener}:{port or cfg['proxy_port']}",
                f"Username = {cfg['proxy_user']}", f"Password = {cfg['proxy_password']}", ""])
    return "\n".join(out)


def run_config_check(path: Path) -> None:
    result = subprocess.run(["wireproxy", "-c", str(path), "-n"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8, check=False)
    if result.returncode:
        raise ValueError("wireproxy کانفیگ تولیدشده را نپذیرفت؛ مقادیر را بررسی کنید.")


def socks_tunnel(local_port: int, username: str, password: str, target: str, target_port: int,
                 local_host: str = "127.0.0.1") -> socket.socket:
    sock = socket.create_connection((local_host, local_port), timeout=7)
    try:
        sock.settimeout(7)
        def receive(size: int) -> bytes:
            chunks = bytearray()
            while len(chunks) < size:
                chunk = sock.recv(size - len(chunks))
                if not chunk:
                    raise ConnectionError("پروکسی اتصال را بست.")
                chunks.extend(chunk)
            return bytes(chunks)
        sock.sendall(b"\x05\x01\x02")
        if receive(2) != b"\x05\x02":
            raise ValueError("پروکسی آزمایشی احراز هویت SOCKS5 را نپذیرفت.")
        user, password_bytes = username.encode(), password.encode()
        if len(user) > 255 or len(password_bytes) > 255:
            raise ValueError("طول اطلاعات ورود پروکسی بیش از حد است.")
        sock.sendall(bytes([1, len(user)]) + user + bytes([len(password_bytes)]) + password_bytes)
        if receive(2) != b"\x01\x00":
            raise ValueError("احراز هویت پروکسی آزمایشی ناموفق بود.")
        try:
            ip = ipaddress.ip_address(target)
            address = bytes([1 if ip.version == 4 else 4]) + ip.packed
        except ValueError:
            host = target.encode("idna")
            if not host or len(host) > 255:
                raise ValueError("نام میزبان مقصد معتبر نیست.")
            address = bytes([3, len(host)]) + host
        sock.sendall(bytes([5, 1, 0]) + address + int(target_port).to_bytes(2, "big"))
        response = receive(4)
        if len(response) != 4 or response[1] != 0:
            raise ValueError("تونل بالا آمد، اما مقصد آزمایشی از داخل WireGuard در دسترس نبود.")
        if response[3] == 1:
            receive(4 + 2)
        elif response[3] == 4:
            receive(16 + 2)
        elif response[3] == 3:
            size = receive(1)
            receive(size[0] + 2)
        return sock
    except (OSError, TimeoutError) as exc:
        raise ValueError("اتصال آزمایشی از مسیر WireGuard برقرار نشد؛ Endpoint، AllowedIPs و مقصد آزمون را بررسی کنید.") from exc
    except Exception:
        sock.close()
        raise


def socks_connect(local_port: int, username: str, password: str, target_ip: str, target_port: int,
                  local_host: str = "127.0.0.1") -> None:
    sock = socks_tunnel(local_port, username, password, target_ip, target_port, local_host)
    sock.close()


def query_exit_ip(local_port: int, username: str, password: str) -> str:
    addresses = socket.getaddrinfo("api.ipify.org", 443, type=socket.SOCK_STREAM)
    last_error = None
    for family, socktype, proto, _, address in addresses:
        raw = None
        secure = None
        try:
            target = address[0]
            raw = socks_tunnel(local_port, username, password, target, 443)
            secure = ssl.create_default_context().wrap_socket(raw, server_hostname="api.ipify.org")
            secure.sendall(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nUser-Agent: WireGate/1\r\nConnection: close\r\n\r\n")
            response = bytearray()
            while len(response) < 4096:
                chunk = secure.recv(1024)
                if not chunk:
                    break
                response.extend(chunk)
            head, _, body = bytes(response).partition(b"\r\n\r\n")
            if b" 200 " not in head.split(b"\r\n", 1)[0]:
                raise ValueError("سرویس تشخیص IP پاسخ موفق نداد.")
            result = body.decode("ascii", errors="strict").strip()
            return str(ipaddress.ip_address(result))
        except Exception as exc:
            last_error = exc
        finally:
            if secure:
                secure.close()
            elif raw:
                raw.close()
    raise ValueError(f"IP خروجی قابل تشخیص نیست: {last_error}")


def _terminate_process(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def _launch_local(config_text: str, path: Path, *, check: bool) -> tuple[subprocess.Popen, int]:
    # wireproxy accepts an address, not an inherited listening socket. Hold the
    # reservation while preparing the config and retry on early exit or timeout.
    for _ in range(3):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
            config = re.sub(r"(?m)^BindAddress\s*=\s*.*$", f"BindAddress = 127.0.0.1:{port}", config_text)
            atomic_write(path, config)
            if check:
                run_config_check(path)
        proc = subprocess.Popen(["wireproxy", "-c", str(path)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        try:
            deadline = time.monotonic() + 3
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        if proc.poll() is None:
                            return proc, port
                except OSError:
                    continue
        except BaseException:
            _terminate_process(proc)
            raise
        _terminate_process(proc)
    raise RuntimeError("wireproxy روی پورت داخلی آماده نشد.")


@contextlib.contextmanager
def temporary_worker(parsed: dict, cfg: dict[str, str]):
    with tempfile.TemporaryDirectory(prefix="wg-test-", dir=DATA) as directory:
        proc, port = _launch_local(proxy_config(parsed, cfg), Path(directory) / "probe.conf", check=True)
        try:
            yield port
        finally:
            _terminate_process(proc)


def start_worker(config_text: str) -> None:
    global WORKER, GATEWAY, WORKER_STARTED
    cfg = settings()
    with WORKER_LOCK:
        _stop_worker_locked()
        WORKER, internal_port = _launch_local(config_text, PROXY_FILE, check=False)
        try:
            GATEWAY = MeteredProxy(cfg["proxy_bind"], int(cfg["proxy_port"]), internal_port,
                                   cfg.get("proxy_allow_ips", ""), USAGE)
            GATEWAY.start()
        except Exception:
            _stop_worker_locked()
            raise
        WORKER_STARTED = time.time()
        EXIT_IP_REFRESH.set()


def _stop_worker_locked() -> None:
    global WORKER, GATEWAY, WORKER_STARTED
    global WORKER_GENERATION, MONITOR_FAILURES
    WORKER_GENERATION += 1
    LIVE_TESTS.clear()
    MONITOR_FAILURES = 0
    if GATEWAY:
        GATEWAY.stop()
        GATEWAY = None
    if WORKER:
        _terminate_process(WORKER)
    WORKER = None
    WORKER_STARTED = 0.0


def stop_worker() -> None:
    with WORKER_LOCK:
        _stop_worker_locked()


def config_path(role: str) -> Path:
    if role == "primary":
        return WG_FILE
    if role == "backup":
        role = "backup_1"
    match = re.fullmatch(r"backup_(\d+)", role)
    if not match:
        raise ValueError("شناسهٔ کانفیگ معتبر نیست.")
    return DATA / f"wireguard-backup-{int(match.group(1))}.conf"


def backup_profiles():
    with db() as conn:
        return conn.execute("SELECT * FROM backup_profiles ORDER BY id").fetchall()


def save_backup_health(profile_id: int, connected: bool, exit_ip: str = "", error: str = "") -> None:
    checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with db() as conn:
        conn.execute("UPDATE backup_profiles SET connected=?,exit_ip=?,checked_at=?,error=? WHERE id=?",
                     (int(connected), exit_ip, checked, error[:200], profile_id))
        conn.commit()


def backup_profile(profile_id: int):
    with db() as conn:
        return conn.execute("SELECT * FROM backup_profiles WHERE id=?", (profile_id,)).fetchone()


def backup_role(profile_id: int) -> str:
    return f"backup_{int(profile_id)}"


def role_title(role: str) -> str:
    if role == "primary":
        return "اصلی"
    if role == "none":
        return "هیچ‌کدام"
    match = re.fullmatch(r"backup_(\d+)", role)
    profile = backup_profile(int(match.group(1))) if match else None
    return (profile["name"] if profile else "بکاپ")


def run_gemini_test(role: str) -> tuple[bool, str]:
    with LIFECYCLE_LOCK:
        return _run_gemini_test_locked(role)


def _run_gemini_test_locked(role: str) -> tuple[bool, str]:
    if role == "primary":
        path = WG_FILE
    else:
        match = re.fullmatch(r"backup_(\d+)", role)
        if not match:
            return False, "شناسهٔ بکاپ معتبر نیست."
        path = config_path(role)
        if not backup_profile(int(match.group(1))):
            return False, "کانفیگ بکاپ پیدا نشد."
    ok, exit_ip, detail = probe_gemini_details(path)
    _save_health(role, (ok, exit_ip, detail), gemini=True)
    return ok, detail


def save_configuration_health(role: str, connected: bool, exit_ip: str = "", error: str = "") -> None:
    checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with db() as conn:
        conn.execute("""INSERT INTO configuration_health(role,connected,exit_ip,checked_at,error)
            VALUES(?,?,?,?,?) ON CONFLICT(role) DO UPDATE SET connected=excluded.connected,
            exit_ip=excluded.exit_ip,checked_at=excluded.checked_at,error=excluded.error""",
            (role, int(connected), exit_ip, checked, error[:200]))
        conn.commit()


def configuration_health(role: str):
    with db() as conn:
        return conn.execute("SELECT * FROM configuration_health WHERE role=?", (role,)).fetchone()


def probe_config_details(path: Path) -> tuple[bool, str, str]:
    if not path.exists():
        return False, "", "کانفیگ وجود ندارد"
    try:
        raw = path.read_text(encoding="utf-8")
        parsed = parse_wireguard(raw)
        cfg = settings()
        target_ip, target_port = cfg["test_ip"], int(cfg["test_port"])
        if not test_target_allowed(parsed, target_ip):
            return False, "", "مقصد آزمون خارج از AllowedIPs است."
        with temporary_worker(parsed, cfg) as local_port:
            socks_connect(local_port, cfg["proxy_user"], cfg["proxy_password"], target_ip, target_port)
            try:
                exit_ip = query_exit_ip(local_port, cfg["proxy_user"], cfg["proxy_password"])
                return True, exit_ip, ""
            except Exception:
                return True, "", "اتصال برقرار است؛ IP خروجی تشخیص داده نشد"
    except Exception as exc:
        return False, "", str(exc)[:200]


def test_gemini_tunnel(local_port: int, cfg: dict[str, str], parsed: dict) -> tuple[bool, str]:
    host = "gemini.google.com"
    raw = tls = None
    try:
        raw = socks_tunnel(local_port, cfg["proxy_user"], cfg["proxy_password"], host, 443)
        raw.settimeout(10)
        tls = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        raw = None
        tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: WireGate/1\r\nConnection: close\r\n\r\n".encode())
        first = tls.recv(1024).split(b"\r\n", 1)[0].decode("ascii", "replace")
        pieces = first.split()
        if len(pieces) < 2 or not pieces[1].isdigit():
            return False, "پاسخ HTTP معتبر از Gemini دریافت نشد."
        status = int(pieces[1])
        if 200 <= status < 400:
            return True, first
        return False, f"Gemini پاسخ HTTP {status} داد."
    except Exception as exc:
        return False, f"اتصال Gemini ناموفق بود ({type(exc).__name__})."
    finally:
        if tls:
            tls.close()
        if raw:
            raw.close()


def probe_gemini_details(path: Path) -> tuple[bool, str, str]:
    if not path.exists():
        return False, "", "فایل کانفیگ وجود ندارد"
    try:
        parsed = parse_wireguard(path.read_text(encoding="utf-8"))
        cfg = settings()
        with temporary_worker(parsed, cfg) as local_port:
            ok, detail = test_gemini_tunnel(local_port, cfg, parsed)
            return ok, "", detail
    except Exception as exc:
        return False, "", str(exc)[:200]


def probe_config_file(path: Path) -> bool:
    return probe_config_details(path)[0]


def refresh_exit_ip() -> int:
    """Return seconds until the next refresh. Never block traffic on ipify."""
    with LIFECYCLE_LOCK:
        if not worker_running():
            return 300
        generation = WORKER_GENERATION
        gateway = GATEWAY
        cfg = settings()
        role = cfg["active_role"]
        if role == "none":
            return 300
        interval = int(cfg["check_interval_minutes"]) * 60
        if cfg["monitor_enabled"] != "1" and LIVE_TESTS.get("exit_ip"):
            return 300
        LIVE_TESTS["looking_up"] = True
    try:
        address = query_exit_ip(gateway.upstream_port, cfg["proxy_user"], cfg["proxy_password"])
    except Exception as exc:
        with LIFECYCLE_LOCK:
            if generation == WORKER_GENERATION:
                LIVE_TESTS["looking_up"] = False
        print(f"[exit-ip] lookup failed: {type(exc).__name__}", flush=True)
        return 60

    with LIFECYCLE_LOCK:
        if (generation != WORKER_GENERATION or gateway is not GATEWAY or not worker_running()
                or settings()["active_role"] != role):
            return 60
        LIVE_TESTS.update(exit_ip=address, looking_up=False)
        # Keep the timestamp and outcome of the last connectivity check intact.
        with db() as conn:
            if role == "primary":
                conn.execute("UPDATE configuration_health SET exit_ip=? WHERE role='primary'", (address,))
            else:
                conn.execute("UPDATE backup_profiles SET exit_ip=? WHERE id=?", (address, int(role.split("_")[1])))
        print(f"[exit-ip] refreshed for {role}", flush=True)
        return interval


def exit_ip_loop() -> None:
    while not TELEGRAM_STOP.is_set():
        EXIT_IP_REFRESH.clear()
        try:
            delay = refresh_exit_ip()
        except Exception as exc:
            print(f"[exit-ip] refresh failed: {type(exc).__name__}", flush=True)
            delay = 60
        EXIT_IP_REFRESH.wait(delay)


def _active_proxy_ok() -> bool:
    return _active_proxy_details()[0]


def _active_proxy_details() -> tuple[bool, str, str]:
    cfg = settings()
    if not GATEWAY or not GATEWAY.thread or not GATEWAY.thread.is_alive():
        return False, "", "گیت‌وی پروکسی متوقف است"
    if not WORKER or WORKER.poll() is not None:
        return False, "", "wireproxy متوقف است"
    try:
        socks_connect(GATEWAY.upstream_port, cfg["proxy_user"], cfg["proxy_password"],
                      cfg["test_ip"], int(cfg["test_port"]))
        try:
            address = query_exit_ip(GATEWAY.upstream_port, cfg["proxy_user"], cfg["proxy_password"])
            LIVE_TESTS["exit_ip"] = address
            return True, address, ""
        except Exception:
            return True, "", "اتصال برقرار است؛ IP خروجی تشخیص داده نشد"
    except Exception as exc:
        return False, "", str(exc)[:200]


def _alert_once(key: str, healthy: bool, message: str) -> None:
    previous = ALERT_STATE.get(key)
    ALERT_STATE[key] = healthy
    if previous == healthy or (previous is None and healthy):
        return
    if not healthy:
        cfg = settings()
        try:
            telegram_send(cfg.get("telegram_token", ""), cfg.get("telegram_chat_id", ""),
                          f"🚨 <b>WireGate · هشدار قطعی</b>\n\n{message}", keyboard=telegram_keyboard())
        except Exception:
            print("[monitor] Telegram alert delivery failed.", flush=True)
    else:
        cfg = settings()
        try:
            label = {"primary": "اصلی", "backup": "بکاپ", "active-worker": "سرویس فعال",
                     "gemini_active": "Gemini", "gemini_primary": "Gemini روی کانفیگ اصلی"}.get(key, key)
            telegram_send(cfg.get("telegram_token", ""), cfg.get("telegram_chat_id", ""),
                          f"✅ <b>WireGate · اتصال برقرار شد</b>\n\nمسیر {html.escape(label)} دوباره پاسخ‌گو است.",
                          keyboard=telegram_keyboard())
        except Exception:
            print("[monitor] Telegram recovery alert delivery failed.", flush=True)


def send_panel_backup() -> None:
    with TELEGRAM_LOCK, tempfile.TemporaryDirectory(prefix="wiregate-backup-", dir=DATA) as temp_name:
        with LIFECYCLE_LOCK:
            cfg = settings()
            token, chat_id = cfg.get("telegram_token", ""), cfg.get("telegram_chat_id", "")
            if not token or not chat_id:
                return
            temp_dir = Path(temp_name)
            archive_path = temp_dir / f"wiregate-backup-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}Z.zip"
            db_snapshot = temp_dir / DB.name
            with db() as source, contextlib.closing(sqlite3.connect(db_snapshot)) as target:
                source.backup(target)
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                root = Path(__file__).resolve().parent
                for name in ("app.py", "monitoring.py", "panel.py", "static/app.js", "static/style.css"):
                    archive.write(root / name, "panel/" + name)
                paths = [config_path(backup_role(row["id"])) for row in backup_profiles()]
                if WG_FILE.exists():
                    paths.append(WG_FILE)
                for path in paths:
                    archive.write(path, "data/" + path.name)
                archive.write(db_snapshot, "data/panel.sqlite3")
            # Verify that generated archives meet the same limits as uploads.
            if archive_path.stat().st_size > MAX_RESTORE_BODY - MAX_BODY:
                raise ValueError("بکاپ بزرگ‌تر از حد مجاز بازیابی است.")
            staged = temp_dir / "verify"
            staged.mkdir(mode=0o700)
            inspect_restore_archive(archive_path.read_bytes(), staged)
            _validate_staged_data(staged)
        telegram_send_document(token, chat_id, archive_path, "📦 نسخهٔ پشتیبان کامل WireGate")


def inspect_restore_archive(payload: bytes, destination: Path) -> list[tuple[Path, Path]]:
    if not payload or len(payload) > MAX_RESTORE_BODY:
        raise ValueError("فایل بکاپ خالی یا بزرگ‌تر از حد مجاز است.")
    extracted: list[tuple[Path, Path]] = []
    total = 0
    names: set[str] = set()
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except zipfile.BadZipFile as exc:
        raise ValueError("فایل انتخاب‌شده ZIP معتبر نیست.") from exc
    with archive:
        if len(archive.infolist()) > 2000:
            raise ValueError("تعداد فایل‌های داخل بکاپ بیش از حد مجاز است.")
        for item in archive.infolist():
            name = item.filename
            parts = name.split("/")
            mode = item.external_attr >> 16
            if (not name or name.startswith("/") or "\\" in name or
                    any(part in ("", ".", "..") for part in parts) or
                    parts[0] not in ("panel", "data") or stat.S_ISLNK(mode)):
                raise ValueError("مسیر یا نوع یکی از فایل‌های بکاپ ایمن نیست.")
            if name in names:
                raise ValueError("نام تکراری در فایل بکاپ وجود دارد.")
            names.add(name)
            total += item.file_size
            if total > 128 * 1024 * 1024 or (item.file_size > 0 and item.compress_size == 0):
                raise ValueError("حجم بازشدهٔ بکاپ بیش از حد مجاز است.")
            if item.compress_size and item.file_size > item.compress_size * 250:
                raise ValueError("نسبت فشرده‌سازی فایل بکاپ بیش از حد مجاز است.")
            if item.is_dir():
                continue
            if parts[0] != "data":
                continue
            # Legacy archives also contain generated files. Never restore those,
            # SQLite sidecars or unrelated data from the upload.
            if len(parts) != 2 or not re.fullmatch(
                    r"panel\.sqlite3|wireguard(?:-backup(?:-[0-9]+)?)?\.conf", parts[1]):
                continue
            target = destination / parts[1]
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.open(item) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            os.chmod(target, 0o600)
            extracted.append((target, DATA.joinpath(*parts[1:])))
    required = {"panel/app.py", "panel/monitoring.py", "data/panel.sqlite3"}
    if not required.issubset(names):
        raise ValueError("این فایل، بکاپ WireGate کامل و پشتیبانی‌شده نیست.")
    db_file = destination / "panel.sqlite3"
    try:
        with contextlib.closing(sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True)) as conn:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if integrity != "ok" or not {"admins", "settings", "config_meta", "configurations"}.issubset(tables):
            raise ValueError("دیتابیس بکاپ سالم یا سازگار نیست.")
    except sqlite3.DatabaseError as exc:
        raise ValueError("دیتابیس داخل بکاپ قابل خواندن نیست.") from exc
    return extracted


def _managed_files(directory: Path) -> list[Path]:
    names = {"panel.sqlite3", "panel.sqlite3-wal", "panel.sqlite3-shm", "panel.sqlite3-journal",
             "wireguard.conf", "wireproxy.conf", "wireguard-backup.conf", ".admin-initialized"}
    return [path for path in directory.iterdir()
            if path.name in names or re.fullmatch(r"wireguard-backup-[0-9]+\.conf", path.name)]


def _validate_staged_data(staged: Path) -> None:
    with contextlib.closing(sqlite3.connect(staged / DB.name)) as conn:
        profile_ids = set()
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='backup_profiles'").fetchone():
            profile_ids = {row[0] for row in conn.execute("SELECT id FROM backup_profiles")}
        if len(profile_ids) > 50 or any(i < 1 for i in profile_ids):
            raise ValueError("فهرست بکاپ‌ها نامعتبر است.")
        if not conn.execute("SELECT 1 FROM admins WHERE id=1 AND length(salt)=16 AND length(digest)=32").fetchone():
            raise ValueError("حساب مدیر در بکاپ نامعتبر است.")
        legacy = conn.execute("SELECT 1 FROM configurations WHERE role='backup'").fetchone()
        primary = conn.execute("SELECT 1 FROM configurations WHERE role='primary'").fetchone()
        enabled = conn.execute("SELECT enabled FROM config_meta WHERE id=1").fetchone()
        cfg = dict(conn.execute("SELECT key,value FROM settings"))
    files = {f"wireguard-backup-{i}.conf" for i in profile_ids}
    if legacy and not profile_ids and (staged / BACKUP_WG_FILE.name).exists():
        files.add(BACKUP_WG_FILE.name)
    if primary or (staged / WG_FILE.name).exists():
        files.add(WG_FILE.name)
    if enabled and enabled[0] and cfg.get("active_role") != "none":
        role = cfg.get("active_role", "primary")
        selected = BACKUP_WG_FILE.name if role == "backup" else config_path(role).name
        if selected not in files:
            raise ValueError("کانفیگ فعال در بکاپ وجود ندارد.")
    keys = set()
    for name in files:
        path = staged / name
        if not path.is_file():
            raise ValueError("فایل کانفیگ در بکاپ وجود ندارد.")
        key = parse_wireguard(path.read_text(encoding="utf-8"))["interface"]["privatekey"]
        if key in keys:
            raise ValueError("کلید خصوصی تکراری است.")
        keys.add(key)
    for path in staged.glob("wireguard*.conf"):
        if path.name not in files:
            raise ValueError("فایل کانفیگ بدون رکورد در بکاپ وجود دارد.")


def recover_interrupted_restore() -> None:
    """Replay the previous generation if a restore ended before commit."""
    previous = DATA / ".restore-previous"
    if not previous.exists():
        return
    if previous.is_symlink():
        raise RuntimeError("Invalid restore recovery directory")
    if (previous / "ready").exists():
        for path in _managed_files(DATA):
            if not (previous / path.name).exists():
                path.unlink()
        for source in _managed_files(previous):
            # Leave the snapshot intact until all replacements have succeeded.
            with tempfile.TemporaryDirectory(dir=DATA) as directory:
                temp = Path(directory) / source.name
                shutil.copy2(source, temp)
                os.replace(temp, DATA / source.name)
        (previous / "ready").unlink()
    shutil.rmtree(previous)


def restore_panel_data(payload: bytes) -> None:
    global USAGE
    with LIFECYCLE_LOCK, PANEL_READ_LOCK, tempfile.TemporaryDirectory(prefix="wiregate-restore-", dir=DATA) as temp:
        staged = Path(temp)
        inspect_restore_archive(payload, staged)
        _validate_staged_data(staged)
        if not CHECK_LOCK.acquire(blocking=False):
            raise RuntimeError("پایش در حال اجرا است. چند لحظه بعد دوباره تلاش کنید.")
        if not TELEGRAM_LOCK.acquire(blocking=False):
            CHECK_LOCK.release()
            raise RuntimeError("عملیات تلگرام در حال اجرا است. چند لحظه بعد دوباره تلاش کنید.")
        try:
            previous = DATA / ".restore-previous"
            previous.mkdir(mode=0o700)
            if MONITOR:
                MONITOR.stop()
            if BACKUP_SCHEDULER:
                BACKUP_SCHEDULER.stop()
            stop_worker()
            if USAGE:
                USAGE.retire()
            try:
                for path in _managed_files(DATA):
                    if path.is_symlink() or not path.is_file():
                        raise ValueError("فایل داده نامعتبر است.")
                    shutil.copy2(path, previous / path.name)
                atomic_write(previous / "ready", "rollback\n")
                for path in _managed_files(DATA):
                    path.unlink()
                for path in _managed_files(staged):
                    os.replace(path, DATA / path.name)
                init_store()
                with db() as conn:
                    conn.execute("UPDATE config_meta SET enabled=0 WHERE EXISTS "
                                 "(SELECT 1 FROM settings WHERE key='active_role' AND value='none')")
                    conn.execute("DELETE FROM sessions")
                    conn.execute("DELETE FROM form_nonces")
                USAGE = UsageStore(DB)
                load_saved_worker(strict=True)
                restart_background_schedulers()
                (previous / "ready").unlink()
            except Exception:
                stop_worker()
                if USAGE:
                    USAGE.retire()
                recover_interrupted_restore()
                USAGE = UsageStore(DB)
                load_saved_worker()
                restart_background_schedulers()
                raise
            ALERT_STATE.clear()
            with FLASH_LOCK:
                FLASH.clear()
            shutil.rmtree(previous, ignore_errors=True)
        finally:
            TELEGRAM_LOCK.release()
            CHECK_LOCK.release()


def _save_health(role: str, result: tuple[bool, str, str], *, gemini: bool = False) -> None:
    # Gemini checks do not measure an exit address. Keep the profile's last observation.
    if gemini and not result[1]:
        previous = configuration_health(role) if role == "primary" else backup_profile(int(role.split("_")[1]))
        if previous:
            result = (result[0], previous["exit_ip"], result[2])
    if role == "primary":
        save_configuration_health(role, *result)
    else:
        save_backup_health(int(role.split("_")[1]), *result)


def _switch_role(role: str, *, automatic: bool = False) -> None:
    with LIFECYCLE_LOCK:
        parsed = parse_wireguard(config_path(role).read_text(encoding="utf-8"))
        cfg = settings()
        old_config = (PROXY_FILE.read_text(encoding="utf-8")
                      if PROXY_FILE.exists() and WORKER and WORKER.poll() is None else None)
        try:
            start_worker(proxy_config(parsed, cfg))
            health = _active_proxy_details()
            _save_health(role, health)
            if not health[0]:
                raise RuntimeError("کانفیگ پس از فعال‌سازی پاسخ نداد.")
            if automatic:
                ok, detail = test_gemini_tunnel(GATEWAY.upstream_port, cfg, parsed)
                remember_gemini(ok)
                _save_health(role, (ok, health[1], detail), gemini=True)
                if not ok:
                    raise RuntimeError("Live Gemini check failed")
            if not automatic or cfg.get("active_role") != role:
                save_settings({"active_role": role,
                               "auto_failback": "1" if automatic and role != "primary" else "0"})
        except Exception:
            if old_config:
                try:
                    start_worker(old_config)
                except Exception:
                    stop_worker()
                    print("[monitor] previous worker could not be restored", flush=True)
            else:
                stop_worker()
            raise


def _monitor_enabled() -> bool:
    with db() as conn:
        return bool(conn.execute("""
            SELECT 1 FROM config_meta WHERE id=1 AND enabled=1
            AND EXISTS (SELECT 1 FROM settings WHERE key='monitor_enabled' AND value='1')
        """).fetchone())


def monitor_check() -> None:
    if not CHECK_LOCK.acquire(blocking=False):
        return
    try:
        _check_once()
    finally:
        CHECK_LOCK.release()


def _check_once() -> None:
    global MONITOR_FAILURES
    scheduler = MONITOR
    with LIFECYCLE_LOCK:
        if scheduler is not MONITOR or not _monitor_enabled():
            return
        cfg = settings()
        generation = WORKER_GENERATION
        active = cfg.get("active_role", "primary")
        path = config_path(active) if active != "none" else None
        gateway = GATEWAY if WORKER and WORKER.poll() is None else None

    try:
        if not path or not path.exists():
            result = (False, "", "کانفیگ فعال موجود نیست.")
        elif gateway:
            parsed = parse_wireguard(path.read_text(encoding="utf-8"))
            ok, detail = test_gemini_tunnel(gateway.upstream_port, cfg, parsed)
            result = (ok, "", detail)
        else:
            result = probe_gemini_details(path)
    except Exception as exc:
        result = (False, "", f"آزمون مسیر فعال ناموفق بود ({type(exc).__name__}).")

    with LIFECYCLE_LOCK:
        if scheduler is not MONITOR or generation != WORKER_GENERATION or not _monitor_enabled():
            return
        if path and path.exists():
            _save_health(active, result, gemini=True)
        if gateway:
            remember_gemini(result[0])
        healthy = bool(gateway and result[0])
        if healthy:
            MONITOR_FAILURES = 0
            _alert_once("gemini_active", True, "")
            # Preserve a deliberate manual choice of backup.
            if active == "primary" or cfg.get("auto_failback") != "1":
                return
        else:
            MONITOR_FAILURES += 1
            if gateway and MONITOR_FAILURES < 2:
                return
            if path and path.exists():
                try:
                    _switch_role(active, automatic=True)
                    _alert_once("gemini_active", True, "")
                    return
                except Exception as exc:
                    print(f"[monitor] active Gemini restart failed: {type(exc).__name__}", flush=True)
                    generation = WORKER_GENERATION

        candidates = ["primary"] if active != "primary" and WG_FILE.exists() else []
        if not healthy:
            candidates.extend(backup_role(row["id"]) for row in backup_profiles()
                              if backup_role(row["id"]) != active)

    for candidate in candidates:
        result = probe_gemini_details(config_path(candidate))
        with LIFECYCLE_LOCK:
            if scheduler is not MONITOR or generation != WORKER_GENERATION or not _monitor_enabled():
                return
            _save_health(candidate, result, gemini=True)
            if not result[0]:
                continue
            try:
                _switch_role(candidate, automatic=True)
            except Exception as exc:
                generation = WORKER_GENERATION
                print(f"[monitor] failed to activate {candidate}: {type(exc).__name__}", flush=True)
                continue
            try:
                telegram_send(cfg.get("telegram_token", ""), cfg.get("telegram_chat_id", ""),
                              f"🔁 <b>WireGate · سوییچ Failover</b>\n\nمسیر فعال اکنون <b>{html.escape(role_title(candidate))}</b> است؛ Gemini پاسخ‌گوست.",
                              keyboard=telegram_keyboard())
            except Exception as exc:
                print(f"[monitor] failover notification failed: {type(exc).__name__}", flush=True)
            _alert_once("gemini_active", True, f"Gemini از مسیر {html.escape(role_title(candidate))} پاسخ‌گو شد.")
            return
    with LIFECYCLE_LOCK:
        if not healthy and scheduler is MONITOR and generation == WORKER_GENERATION:
            _alert_once("gemini_active", False,
                        "آزمون Gemini پس از تکرار، ری‌استارت و بررسی بکاپ‌ها همچنان ناموفق است.")


def monitor_restart() -> None:
    # A simultaneous switch already replaces the worker.
    if not LIFECYCLE_LOCK.acquire(blocking=False):
        return
    try:
        if not _monitor_enabled():
            return
        cfg = settings()
        role = cfg.get("active_role", "primary")
        if role != "none" and config_path(role).exists():
            try:
                parsed = parse_wireguard(config_path(role).read_text(encoding="utf-8"))
                start_worker(proxy_config(parsed, cfg))
                health = _active_proxy_details()
                _save_health(role, health)
                if health[0]:
                    return
            except Exception as exc:
                print(f"[monitor] scheduled restart failed: {type(exc).__name__}", flush=True)
    finally:
        LIFECYCLE_LOCK.release()
    monitor_check()


def telegram_keyboard() -> dict:
    rows = [
        [{"text": "🔄 وضعیت سرویس", "callback_data": "status"}, {"text": "🛣️ کانفیگ‌ها", "callback_data": "configs"}],
        [{"text": "📊 مصرف امروز", "callback_data": "volume"}, {"text": "📅 مصرف ۷ روز", "callback_data": "usage"}],
        [{"text": "🧪 تست کانفیگ اصلی", "callback_data": "test_primary"}],
    ]
    if mini_available(settings()):
        rows.insert(0, [{"text": "باز کردن پنل WireGate", "web_app": {"url": mini_app_url()}}])
    for profile in backup_profiles():
        rows.append([{"text": f"🧪 تست بکاپ {profile['id']}", "callback_data": f"test_backup_{profile['id']}"}])
    rows.append([{"text": "📦 پشتیبان‌گیری", "callback_data": "backup"}])
    return {"inline_keyboard": rows}


def usage_by_ip(rows: list[tuple]) -> list[dict]:
    grouped: dict[str, dict] = {}
    for day, ip, up, down, connections in rows:
        item = grouped.setdefault(ip, {"ip": ip, "up": 0, "down": 0, "connections": 0, "days": []})
        item["up"] += up
        item["down"] += down
        item["connections"] += connections
        item["days"].append((day, up, down, connections))
    return sorted(grouped.values(), key=lambda item: (-(item["up"] + item["down"]), item["ip"]))


def format_uptime(seconds: int) -> str:
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    return (f"{days} روز و " if days else "") + f"{hours:02d}:{minutes:02d}"


def health_label(role: str) -> str:
    health = configuration_health(role)
    if not health:
        return "⚪ هنوز بررسی نشده"
    if health["connected"]:
        exit_ip = html.escape(health["exit_ip"] or "نامشخص")
        return f"🟢 متصل · خروجی <code>{exit_ip}</code>"
    return "🔴 قطع"


def tehran_time(value: str) -> str:
    if not value:
        return "ثبت نشده"
    try:
        stamp = datetime.strptime(value, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
        return stamp.astimezone(ZoneInfo("Asia/Tehran")).strftime("%H:%M · %Y-%m-%d")
    except Exception:
        return value


def telegram_configs() -> str:
    cfg = settings()
    with db() as conn:
        rows = {row["role"]: row for row in conn.execute("SELECT role,name FROM configurations")}
    parts = ["🛣️ <b>وضعیت مسیرها</b>"]
    configs = [("primary", "اصلی", rows.get("primary"), configuration_health("primary"))]
    configs.extend((backup_role(profile["id"]), f"بکاپ {profile['id']}", profile, profile) for profile in backup_profiles())
    for role, title, row, health in configs:
        label = html.escape(row["name"] if row else "ثبت نشده")
        active = " · <b>مسیر فعال</b>" if cfg.get("active_role") == role else ""
        status = (f"🟢 متصل · خروجی <code>{html.escape(health['exit_ip'] or 'نامشخص')}</code>"
                  if health and health["connected"] else ("🔴 قطع" if health else "⚪ هنوز بررسی نشده")) if row else "⚪ ثبت نشده"
        checked = f"\n   <i>بررسی: {html.escape(tehran_time(health['checked_at']))}</i>" if health and health["checked_at"] else ""
        parts.append(f"\n<b>{'🟢' if health and health['connected'] else '⚪'} {title}</b> · {label}{active}\n   {status}{checked}")
    parts.append(f"\n\n<i>آزمون سلامت هر {e(settings().get('check_interval_minutes','5'))} دقیقه انجام می‌شود.</i>")
    return "".join(parts)


def telegram_status() -> str:
    cfg = settings()
    with WORKER_LOCK:
        running = bool(WORKER and WORKER.poll() is None)
        gateway = GATEWAY.status() if GATEWAY else {"connections": 0, "users": 0, "ips": 0}
    uptime = max(0, int(time.time() - WORKER_STARTED)) if running and WORKER_STARTED else 0
    rows = USAGE.totals(1) if USAGE else []
    used = sum(row[2] + row[3] for row in rows)
    active = role_title(cfg.get("active_role", "none"))
    state = "🟢 آنلاین" if running else "🔴 آفلاین"
    return (f"🛰️ <b>WireGate · گزارش سرویس</b>\n\n"
            f"{state} · مسیر فعال: <b>{active}</b>\n"
            f"⏱️ آپ‌تایم اتصال: <b>{format_uptime(uptime)}</b>\n"
            f"📊 مصرف امروز: <b>{format_bytes(used)}</b>\n"
            f"🔌 کانکشن فعال: <b>{gateway['connections']}</b>\n"
            f"👥 آیپی‌های متصل: <b>{gateway['ips']}</b>\n\n"
            f"{telegram_configs()}")


def telegram_volume(days: int = 1) -> str:
    rows = USAGE.totals(days) if USAGE else []
    clients = usage_by_ip(rows)
    total_up = sum(item["up"] for item in clients)
    total_down = sum(item["down"] for item in clients)
    total = total_up + total_down
    period = "امروز" if days == 1 else f"{days} روز اخیر"
    lines = [f"📊 <b>مصرف {period}</b>",
             f"\nمجموع: <b>{format_bytes(total)}</b>",
             f"\n⬇️ دانلود {format_bytes(total_down)}  ·  ⬆️ آپلود {format_bytes(total_up)}",
             f"\n👥 {len(clients)} IP با مصرف ثبت‌شده"]
    if clients:
        lines.append("\n\n<b>مصرف به تفکیک IP</b>")
        shown = 0
        for item in clients:
            amount = item["up"] + item["down"]
            share = round(amount * 100 / total) if total else 0
            block = (f"\n\n<b>{shown + 1}.</b> <code>{html.escape(item['ip'])}</code>"
                     f"\nمجموع <b>{format_bytes(amount)}</b> · {share}٪ از کل"
                     f"\n⬇️ {format_bytes(item['down'])}  ·  ⬆️ {format_bytes(item['up'])}  ·  {item['connections']} اتصال ثبت‌شده")
            if len("".join(lines)) + len(block) + 100 > 3900:
                break
            lines.append(block)
            shown += 1
        if shown < len(clients):
            lines.append(f"\n\n<i>{len(clients) - shown} IP دیگر در پنل وب نمایش داده می‌شود.</i>")
    else:
        lines.append("\n\n<i>هنوز مصرفی ثبت نشده است.</i>")
    return "".join(lines)


def telegram_help() -> str:
    return ("✨ <b>به WireGate خوش آمدید</b>\n\n"
            "از دکمه‌های پایین برای دیدن وضعیت لحظه‌ای تونل‌ها، مصرف و اتصال‌ها استفاده کنید.\n\n"
            "<code>/ssl</code> تاریخ انقضای گواهی پنل\n"
            "<code>/panel</code> باز کردن پنل مدیریت در تلگرام\n"
            "<code>/status</code> وضعیت سرویس و آپ‌تایم\n"
            "<code>/configs</code> وضعیت اصلی و بکاپ و IP خروجی\n"
            "<code>/test</code> آزمون Gemini روی مسیر فعال\n"
            "<code>/volume</code> مصرف امروز به تفکیک IP\n"
            "<code>/usage</code> مصرف ۷ روز اخیر\n"
            "<code>/help</code> راهنما")


CERTIFICATE_REMINDERS = (1, 3, 7, 14, 30)


def certificate_expiry(url: str) -> int:
    """Read the publicly trusted certificate served by our local Caddy listener."""
    origin = urllib.parse.urlsplit(url)
    context = ssl.create_default_context()
    with socket.create_connection(("127.0.0.1", origin.port or 443), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=origin.hostname) as tls:
            return int(ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]))


def certificate_message(url: str, expiry: int, now: int, cached: bool) -> str:
    remaining = expiry - now
    days = max(0, (remaining + 86399) // 86400)
    when = datetime.fromtimestamp(expiry, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    local = tehran_time(when)
    zone = "" if local.endswith("UTC") else " (تهران)"
    status = f"{panel.fa(days)} روز تا انقضا" if remaining > 0 else "مهلت این گواهی تمام شده است."
    warning = "\n⚠️ بررسی زنده ناموفق بود. این تاریخ مربوط به آخرین گواهی تأییدشده است." if cached else ""
    return (f"<b>گواهی SSL پنل WireGate</b>\n<code>{e(url)}</code>\n"
            f"تاریخ انقضا: <code>{local}</code>{zone}\n{status}{warning}")


def check_certificate(*, notify: bool = False) -> str:
    url = mini_app_url()
    if not url:
        return "نشانی امن پنل تنظیم نشده است."
    with TELEGRAM_LOCK:
        cfg = settings()
        if notify and not mini_available(cfg):
            return ""
        cached = False
        try:
            expiry = certificate_expiry(url)
        except (OSError, ValueError, KeyError) as exc:
            print(f"[ssl] certificate check failed: {type(exc).__name__}", flush=True)
            if cfg.get("ssl_origin") != url or not cfg.get("ssl_expiry", "").isdigit():
                return "بررسی گواهی پنل ممکن نشد. اتصال HTTPS را بررسی کنید."
            expiry = int(cfg["ssl_expiry"])
            cached = True
        if cfg.get("ssl_origin") != url or cfg.get("ssl_expiry") != str(expiry):
            save_settings({"ssl_origin": url, "ssl_expiry": str(expiry)})
        now = int(time.time())
        message = certificate_message(url, expiry, now, cached)
        if not notify:
            return message
        remaining = expiry - now
        stage = 0 if remaining <= 0 else next(
            (days for days in CERTIFICATE_REMINDERS if remaining <= days * 86400), None)
        if stage is None:
            return message
        marker = f"{url}|{cfg['telegram_chat_id']}|{expiry}|{stage}"
        if marker != cfg.get("ssl_last_reminder"):
            telegram_send(cfg["telegram_token"], cfg["telegram_chat_id"],
                          "🔔 <b>یادآوری تمدید گواهی</b>\n\n" + message +
                          "\n\nلطفاً گواهی را تمدید کنید و با /ssl تاریخ جدید را بررسی کنید.")
            save_settings({"ssl_last_reminder": marker})
            print(f"[ssl] reminder sent for threshold {stage}", flush=True)
        return message


def certificate_loop() -> None:
    while not TELEGRAM_STOP.is_set():
        try:
            check_certificate(notify=True)
            delay = 3600
        except Exception as exc:
            print(f"[ssl] reminder failed: {type(exc).__name__}", flush=True)
            delay = 300
        TELEGRAM_STOP.wait(delay)


def telegram_report(kind: str) -> str:
    if kind == "ssl":
        return check_certificate()
    if kind == "panel":
        if mini_available(settings()):
            return "برای ورود به پنل، دکمهٔ زیر را بزنید و با رمز مدیر وارد شوید."
        return "مینی‌اپ فعال نیست. تنظیمات HTTPS و شناسهٔ گفت‌وگوی خصوصی را بررسی کنید."
    if kind in ("start", "help"):
        return telegram_help()
    if kind == "configs":
        return telegram_configs()
    if kind == "volume":
        return telegram_volume(1)
    if kind == "usage":
        return telegram_volume(7)
    if kind == "backup":
        return "📦 <b>در حال ساخت و ارسال نسخهٔ پشتیبان کامل…</b>"
    return telegram_status()


def send_bot_backup() -> None:
    send_panel_backup()


def telegram_poll() -> None:
    offset = 0
    registered_token = ""
    previous_token = ""
    while not TELEGRAM_STOP.is_set():
        with LIFECYCLE_LOCK:
            cfg = settings()
        token, allowed_chat = cfg.get("telegram_token", ""), cfg.get("telegram_chat_id", "")
        if token != previous_token:
            previous_token = token
            offset = 0
        if not token or not allowed_chat:
            registered_token = ""
            TELEGRAM_STOP.wait(10)
            continue
        try:
            if token != registered_token:
                try:
                    telegram_set_commands(token)
                    registered_token = token
                except Exception as exc:
                    print(f"[telegram] command registration failed: {type(exc).__name__}", flush=True)
            updates = telegram_updates(token, offset)
            with TELEGRAM_LOCK:
                with LIFECYCLE_LOCK:
                    current = settings()
                if token != current.get("telegram_token") or allowed_chat != current.get("telegram_chat_id"):
                    offset = 0
                    continue
                for update in updates:
                    update_offset = int(update.get("update_id", 0)) + 1
                    callback = update.get("callback_query")
                    if callback:
                        chat = str(((callback.get("message") or {}).get("chat") or {}).get("id", ""))
                        if chat == allowed_chat:
                            kind = callback.get("data", "status")
                            with contextlib.suppress(Exception):
                                telegram_answer_callback(token, callback.get("id", ""), "در حال آماده‌سازی گزارش…")
                            if kind == "backup":
                                send_panel_backup()
                            elif kind == "test_primary" or re.fullmatch(r"test_backup_\d+", kind):
                                role = "primary" if kind == "test_primary" else kind.removeprefix("test_")
                                ok, detail = run_gemini_test(role)
                                label = html.escape(role_title(role))
                                telegram_send(token, allowed_chat,
                                              f"{'✅' if ok else '❌'} <b>آزمون Gemini · {label}</b>\n\n{html.escape(detail)}",
                                              keyboard=telegram_keyboard())
                            else:
                                telegram_send(token, allowed_chat, telegram_report(kind), keyboard=telegram_keyboard())
                        offset = max(offset, update_offset)
                        continue
                    msg = update.get("message") or {}
                    chat = str((msg.get("chat") or {}).get("id", ""))
                    text = (msg.get("text") or "").strip()
                    command = text.split()[0].lower().split("@", 1)[0].lstrip("/") if text else ""
                    if chat == allowed_chat and command in ("ssl", "panel", "start", "help", "status", "configs", "volume", "usage", "backup", "test"):
                        if command == "backup":
                            send_panel_backup()
                        elif command == "test":
                            role = settings().get("active_role", "primary")
                            ok, detail = run_gemini_test(role)
                            telegram_send(token, allowed_chat,
                                          f"{'✅' if ok else '❌'} <b>آزمون Gemini · {html.escape(role_title(role))}</b>\n\n{html.escape(detail)}",
                                          keyboard=telegram_keyboard())
                        else:
                            telegram_send(token, allowed_chat, telegram_report(command), keyboard=telegram_keyboard())
                    offset = max(offset, update_offset)
        except Exception as exc:
            print(f"[telegram] polling or response failed: {type(exc).__name__}; pending update retained", flush=True)
            TELEGRAM_STOP.wait(2)


def restart_background_schedulers() -> None:
    global MONITOR, BACKUP_SCHEDULER
    if MONITOR:
        MONITOR.stop()
    if BACKUP_SCHEDULER:
        BACKUP_SCHEDULER.stop()
    cfg = settings()
    MONITOR = Monitor(monitor_check, monitor_restart,
                      interval=int(cfg.get("check_interval_minutes", "5")) * 60,
                      restart_interval=int(cfg.get("restart_interval_hours", "12")) * 3600)
    MONITOR.start()
    BACKUP_SCHEDULER = None
    if cfg.get("telegram_token") and cfg.get("telegram_chat_id"):
        BACKUP_SCHEDULER = BackupScheduler(send_bot_backup,
                                           int(cfg.get("backup_interval_days", "2")) * 86400)
        BACKUP_SCHEDULER.start()


def start_background_services() -> None:
    global USAGE, TELEGRAM_THREAD
    if USAGE is None:
        USAGE = UsageStore(DB)
    restart_background_schedulers()
    TELEGRAM_STOP.clear()
    TELEGRAM_THREAD = threading.Thread(target=telegram_poll, name="wiregate-telegram", daemon=True)
    TELEGRAM_THREAD.start()
    threading.Thread(target=exit_ip_loop, name="wiregate-exit-ip", daemon=True).start()
    threading.Thread(target=certificate_loop, name="wiregate-ssl", daemon=True).start()


def load_saved_worker(*, strict: bool = False) -> None:
    with db() as conn:
        row = conn.execute("SELECT enabled FROM config_meta WHERE id=1").fetchone()
    if row and row["enabled"]:
        try:
            role = settings().get("active_role", "primary")
            if role == "none":
                return
            path = config_path(role)
            if not path.exists():
                return
            parsed = parse_wireguard(path.read_text(encoding="utf-8"))
            start_worker(proxy_config(parsed, settings()))
        except Exception:
            if strict:
                raise
            with db() as conn:
                conn.execute("UPDATE config_meta SET enabled=0 WHERE id=1")
                conn.commit()


def flash(kind: str, message: str) -> str:
    token = secrets.token_urlsafe(16)
    with FLASH_LOCK:
        FLASH[token] = (kind, message, time.time() + 30)
    return token


def consume_flash(token: str) -> tuple[str, str] | None:
    with FLASH_LOCK:
        for key, value in list(FLASH.items()):
            if value[2] < time.time():
                FLASH.pop(key, None)
        value = FLASH.pop(token, None)
    return value[:2] if value else None


def mini_app_url() -> str:
    """Only enable an operator-provided HTTPS origin with secure login cookies."""
    value = os.environ.get("TELEGRAM_WEBAPP_URL", "").strip()
    if not value or os.environ.get("PANEL_SECURE_COOKIE") != "1":
        return ""
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname or ""
        if (parsed.scheme != "https" or parsed.path not in ("", "/") or
                parsed.port not in (443, 18080, None) or parsed.netloc.lower() not in (host, host + ":443", host + ":18080") or
                not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host) or
                any(c in value for c in "?#") or any(c.isspace() for c in value)):
            return ""
        return f"https://{host}:18080/" if parsed.port == 18080 else f"https://{host}/"
    except ValueError:
        return ""


def mini_available(cfg):
    return bool(mini_app_url() and cfg.get("telegram_token") and
                re.fullmatch(r"[1-9][0-9]*", cfg.get("telegram_chat_id", "")))


def monitoring_label(cfg):
    if cfg["monitor_enabled"] != "1":
        return "پایش خاموش"
    return f"بررسی مسیر فعال هر {panel.fa(int(cfg['check_interval_minutes']))} دقیقه"


def dashboard_state():
    cfg = settings()
    role = cfg["active_role"]
    with db() as conn:
        meta = conn.execute("SELECT enabled FROM config_meta WHERE id=1").fetchone()
        if role == "primary":
            row = conn.execute("SELECT name,endpoint FROM configurations WHERE role='primary'").fetchone()
        elif role != "none":
            row = backup_profile(int(role.split("_")[1]))
        else:
            row = None
    with WORKER_LOCK:
        running = worker_running()
        gateway = GATEWAY.status() if GATEWAY else {"connections": 0, "users": 0, "ips": 0, "clients": []}
        uptime = max(0, int(time.time() - WORKER_STARTED)) if running else 0
        live = dict(LIVE_TESTS) if running else {}
    name = "انتخاب نشده"
    if row:
        prefix = "اصلی" if role == "primary" else "پشتیبان"
        name = f"{prefix} · {row['name']}"
    listener = cfg["proxy_bind"]
    if ":" in listener:
        listener = f"[{listener}]"
    today = USAGE.totals(1) if USAGE else []
    if running and role.startswith("backup_"):
        name += " (خودکار)" if cfg.get("auto_failback") == "1" else " (انتخاب دستی)"
    health = "آزمون زنده انجام نشده" if running else "پروکسی متوقف است"
    if "gemini" in live:
        health = "Gemini در دسترس" if live["gemini"] else "آزمون Gemini ناموفق"
    return {"running": running, "configured": bool(meta), "enabled": bool(meta and meta["enabled"]),
            "active_role": role, "name": name, "endpoint": row["endpoint"] if row else "—",
            "has_profile": bool(row and config_path(role).is_file()),
            "proxy_bind": cfg["proxy_bind"], "proxy_port": int(cfg["proxy_port"]),
            "listener": f"{listener}:{cfg['proxy_port']}", "today": format_bytes(sum(r[2]+r[3] for r in today)),
            "uptime": format_uptime(uptime) if running else "—", "health": health,
            "checked": live.get("checked", ""), "exit_ip": live.get("exit_ip", "در حال بررسی…" if live.get("looking_up") else "نامشخص"),
            "monitor": monitoring_label(cfg) if meta and meta["enabled"] else "پایش متوقف", **gateway}


def remember_gemini(ok):
    LIVE_TESTS["gemini"] = ok
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    LIVE_TESTS["checked"] = "آخرین آزمون · " + tehran_time(stamp)


def worker_running():
    with WORKER_LOCK:
        return bool(WORKER and WORKER.poll() is None and GATEWAY and GATEWAY.thread.is_alive())


class Handler(BaseHTTPRequestHandler):
    server_version = "WireGate"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        # Request paths never contain credentials; still omit query strings and user input.
        path = getattr(self, "path", "<invalid request>")
        command = getattr(self, "command", "UNKNOWN")
        print(f"[web] {self.address_string()} {command} {path.split('?')[0]}", flush=True)

    def send_bytes(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, path: str, headers: dict[str, str] | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", path)
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()

    def body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("طول درخواست معتبر نیست.")
        limit = MAX_RESTORE_BODY if urllib.parse.urlparse(self.path).path == "/restore" else MAX_BODY
        if length < 0 or length > limit:
            raise ValueError("حجم درخواست بیش از حد مجاز است.")
        return self.rfile.read(length)

    def form(self, raw: bytes | None = None) -> dict[str, object]:
        raw = self.body() if raw is None else raw
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/form-data"):
            if "\r" in ctype or "\n" in ctype:
                raise ValueError("هدر بارگذاری فایل نامعتبر است.")
            msg = BytesParser(policy=policy.default).parsebytes(
                b"MIME-Version: 1.0\r\nContent-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
            values: dict[str, object] = {}
            if not msg.is_multipart():
                raise ValueError("فرمت بارگذاری فایل معتبر نیست.")
            for part in msg.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if not name:
                    continue
                payload = part.get_payload(decode=True) or b""
                if part.get_filename():
                    values[name + "__filename"] = Path(part.get_filename()).name[:128]
                    values[name] = payload if name == "restore_archive" else payload.decode("utf-8", errors="strict")
                else:
                    values[name] = payload.decode("utf-8", errors="strict")
            return values
        parsed = urllib.parse.parse_qs(raw.decode("utf-8", errors="strict"), keep_blank_values=True)
        return {key: value[-1] for key, value in parsed.items()}

    def csrf_ok(self, form: dict[str, str], auth: tuple[str, str] | None) -> bool:
        return bool(auth and secrets.compare_digest(form.get("csrf", ""), auth[1]))

    def require_auth(self) -> tuple[str, str] | None:
        auth = session(self)
        if not auth:
            self.redirect("/login")
            return None
        return auth

    def render(self, title: str, body: str, active: str, notice: tuple[str, str] | None = None) -> None:
        auth = session(self)
        self.send_bytes(200, page(title, body, active=active, notice=notice, csrf=auth[1] if auth else ""))

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/static/"):
            asset = path.removeprefix("/static/")
            if asset not in ("style.css", "app.js"):
                self.send_error(404)
                return
            file = Path(__file__).resolve().parent / "static" / asset
            try:
                data = file.read_bytes()
            except OSError:
                self.send_error(404)
                return
            ctype = "text/css; charset=utf-8" if asset.endswith(".css") else "text/javascript; charset=utf-8"
            self.send_bytes(200, data, ctype)
            return
        if path == "/healthz":
            self.send_bytes(200, b'{"ok":true}', "application/json")
            return
        with PANEL_READ_LOCK:
            self.render_panel(path)

    def render_panel(self, path: str) -> None:
        if not configured():
            self.send_bytes(503, page("راه‌اندازی پنل", '<div class="auth-wrap"><div class="auth-card"><h2>پنل هنوز راه‌اندازی نشده</h2><p class="muted">نصب‌کنندهٔ سرور را دوباره اجرا کنید تا رمز مدیر ساخته شود.</p></div></div>', user=False))
            return
        auth = session(self)
        if not auth:
            if path != "/login":
                self.redirect("/login")
                return
            nonce = create_nonce("login")
            self.send_bytes(200, panel.login(nonce))
            return
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        notice = consume_flash(query.get("m", [""])[0]) if query.get("m") else None
        if path == "/login" and auth:
            self.redirect("/")
            return
        if path in ("/", "/status"):
            # Restore holds the lifecycle lock before the panel lock. Never wait
            # in the opposite order, or show an uncommitted worker transition.
            if not LIFECYCLE_LOCK.acquire(blocking=False):
                if path == "/status":
                    self.send_bytes(503, b'{"busy":true}', "application/json")
                    return
                self.send_bytes(503, page("در حال تغییر مسیر", '<p>کمی بعد دوباره تلاش کنید.</p><a href="/">تلاش دوباره</a>', user=False))
                return
            try:
                state = dashboard_state()
            finally:
                LIFECYCLE_LOCK.release()
            if path == "/status":
                self.send_bytes(200, json.dumps(state).encode(), "application/json")
                return
            rows = USAGE.totals(7) if USAGE else []
            self.render("نمای کلی", panel.overview(state, rows, backup_profiles(), auth[1]), "home", notice)
            return
        if path == "/wireguard":
            cfg = settings()
            with db() as conn:
                row = conn.execute("SELECT * FROM configurations WHERE role='primary'").fetchone()
            current = ""
            body = ""
            if row and WG_FILE.exists():
                current = row["name"]
                health = configuration_health("primary")
                body = panel.profile(row, health, "primary", 0, cfg["active_role"] == "primary" and worker_running(),
                                     True, tehran_time(health["checked_at"] if health else ""), auth[1])
            self.render("اتصال اصلی", body + panel.upload(cfg, auth[1], True, current), "wireguard", notice)
            return
        if path == "/config/edit":
            role = query.get("role", [""])[0]
            if role != "primary" and not re.fullmatch(r"backup_[0-9]{1,19}", role):
                self.send_error(400)
                return
            with db() as conn:
                row = (conn.execute("SELECT name FROM configurations WHERE role='primary'").fetchone()
                       if role == "primary" else backup_profile(int(role.split("_")[1])))
            if not row or not config_path(role).is_file():
                self.send_error(404)
                return
            raw = config_path(role).read_text(encoding="utf-8")
            body = panel.editor(row["name"], role, editor_text(raw), auth[1])
            self.render("ویرایش اتصال", body, "wireguard" if role == "primary" else "backup", notice)
            return
        if path == "/backup":
            cfg = settings()
            selected = cfg["active_role"] if worker_running() else "none"
            cards = []
            for rank, profile in enumerate(backup_profiles(), 1):
                role = backup_role(profile["id"])
                card = panel.profile(profile, profile, role, rank, role == selected, WG_FILE.exists(),
                                     tehran_time(profile["checked_at"]), auth[1])
                if role == selected:
                    cards.insert(0, card)
                else:
                    cards.append(card)
            self.render("اتصال‌های پشتیبان", panel.backups(cards, monitoring_label(cfg), cfg, auth[1]), "backup", notice)
            return
        if path == "/usage":
            try:
                days = max(1, min(90, int(query.get("days", ["7"])[0])))
            except ValueError:
                days = 7
            clients = usage_by_ip(USAGE.totals(days) if USAGE else [])
            with WORKER_LOCK:
                gateway = GATEWAY.status() if GATEWAY else {"connections": 0, "clients": []}
            self.render("گزارش مصرف", panel.usage(days, clients, gateway), "usage", notice)
            return
        if path == "/settings":
            cfg = settings()
            mini = ("مینی‌اپ فعال است. در گفت‌وگوی خصوصی با ربات دستور /panel را بفرستید."
                    if mini_available(cfg) else
                    "مینی‌اپ غیرفعال است. نشانی HTTPS، کوکی امن و شناسهٔ گفت‌وگوی خصوصی لازم است.")
            self.render("تنظیمات", panel.settings_page(cfg, auth[1], mini), "settings", notice)
            return
        self.send_error(404)

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        # Login uses a nonce and authenticated forms use session CSRF. Chromium may
        # rewrite Origin for loopback forwarding, so reject only an explicit
        # cross-site Fetch Metadata request here.
        if self.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
            self.send_error(403)
            return
        try:
            form = self.form()
        except (ValueError, UnicodeError) as exc:
            self.send_bytes(400, page("درخواست نامعتبر", f'<div class="notice error">{e(exc)}</div><a href="/">بازگشت</a>', user=False))
            return
        with LIFECYCLE_LOCK:
            self.submit_form(path, form)

    def submit_form(self, path: str, form: dict[str, object]) -> None:
        if path == "/login":
            if not consume_nonce("login", form.get("nonce", "")):
                self.send_error(403)
                return
            ip = self.client_address[0]
            if self.server.address_family == socket.AF_UNIX:
                # The private socket is shared only with Caddy, which overwrites this header.
                with contextlib.suppress(ValueError):
                    ip = str(ipaddress.ip_address(self.headers.get("X-Real-IP", "")))
            if not authenticate(ip, form.get("password", "")):
                self.send_bytes(401, page("ورود مدیر", '<div class="notice error">ورود ناموفق است؛ اگر تلاش‌ها ادامه یابد، IP موقتاً مسدود می‌شود.</div><a href="/login">تلاش دوباره</a>', user=False))
                return
            token = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(24)
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            with db() as conn:
                conn.execute("INSERT INTO sessions(token_hash,csrf,expires) VALUES(?,?,?)", (token_hash, csrf, int(time.time()) + SESSION_TTL))
                conn.execute("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
                conn.commit()
            secure = "; Secure" if os.environ.get("PANEL_SECURE_COOKIE", "0") == "1" else ""
            self.redirect("/", {"Set-Cookie": f"wgpanel_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}{secure}"})
            return
        auth = self.require_auth()
        if not auth:
            return
        if not self.csrf_ok(form, auth):
            self.send_error(403)
            return
        self.handle_action(path, form, auth)

    def handle_action(self, path: str, form: dict[str, object], auth: tuple[str, str]) -> None:
        if path in ("/toggle", "/check") and "expected" in form and form["expected"] != settings()["active_role"]:
            self.redirect("/?m=" + flash("error", "مسیر تغییر کرده است. وضعیت را دوباره بررسی کنید."))
            return
        if path == "/check":
            try:
                if not worker_running():
                    raise ValueError("پروکسی متوقف است.")
                cfg = settings()
                parsed = parse_wireguard(config_path(cfg["active_role"]).read_text(encoding="utf-8"))
                tcp, address, _ = _active_proxy_details()
                ok, detail = test_gemini_tunnel(GATEWAY.upstream_port, cfg, parsed)
                remember_gemini(ok)
                _save_health(cfg["active_role"], (ok, address, detail), gemini=True)
                message = ("آزمون TCP موفق" if tcp else "آزمون TCP ناموفق") + " · " + ("Gemini در دسترس" if ok else "Gemini ناموفق")
                token = flash("success" if tcp and ok else "error", message)
            except Exception:
                token = flash("error", "آزمون مسیر انجام نشد. وضعیت پروکسی را بررسی کنید.")
            self.redirect("/?m=" + token)
            return
        if path == "/restore":
            try:
                filename = str(form.get("restore_archive__filename", ""))
                payload = form.get("restore_archive")
                if not filename.lower().endswith(".zip") or not isinstance(payload, bytes):
                    raise ValueError("یک فایل ZIP بکاپ WireGate انتخاب کنید.")
                restore_panel_data(payload)
                self.redirect("/login")
            except Exception as exc:
                print(f"[restore] restore failed: {type(exc).__name__}", flush=True)
                if not MONITOR or not MONITOR.thread.is_alive():
                    with contextlib.suppress(Exception):
                        restart_background_schedulers()
                self.redirect("/settings?m=" + flash("error", str(exc)[:180]))
            return
        if path == "/config/test":
            role = str(form.get("role", ""))
            if role != "primary" and not re.fullmatch(r"backup_\d+", role):
                self.send_error(400)
                return
            ok, detail = run_gemini_test(role)
            label = role_title(role)
            destination = "/wireguard" if role == "primary" else "/backup"
            message = (f"آزمون gemini.google.com روی «{label}» موفق بود: {detail}" if ok
                       else f"آزمون gemini.google.com روی «{label}» ناموفق بود: {detail}")
            self.redirect(destination + "?m=" + flash("success" if ok else "error", message))
            return
        if path == "/config/edit":
            role = form.get("role", "")
            role = str(role)
            if role != "primary" and not re.fullmatch(r"backup_\d+", role):
                self.send_error(400)
                return
            target_file = config_path(role)
            if not target_file.is_file() or (role != "primary" and not backup_profile(int(role.split("_")[1]))):
                self.send_error(404)
                return
            old_text = target_file.read_text(encoding="utf-8")
            old_proxy = PROXY_FILE.read_text(encoding="utf-8") if PROXY_FILE.exists() and WORKER and WORKER.poll() is None else None
            active_role = settings().get("active_role", "primary")
            was_active = role == active_role and old_proxy is not None
            temp_path = None
            try:
                raw = resolve_editor_keys(form.get("config", ""), old_text)
                parsed = parse_wireguard(raw)
                test_ip, test_port = settings()["test_ip"], int(settings()["test_port"])
                if not test_target_allowed(parsed, test_ip):
                    raise ValueError("مقصد آزمون باید داخل AllowedIPs این کانفیگ باشد.")
                other_files = [WG_FILE] if role != "primary" else []
                other_files.extend(config_path(backup_role(profile["id"])) for profile in backup_profiles()
                                   if backup_role(profile["id"]) != role)
                for other_file in other_files:
                    if not other_file.exists():
                        continue
                    other = parse_wireguard(other_file.read_text(encoding="utf-8"))
                    if secrets.compare_digest(parsed["interface"]["privatekey"], other["interface"]["privatekey"]):
                        raise ValueError("هر کانفیگ باید کلید خصوصی جداگانه داشته باشد.")
                name = form.get("name", "").strip()[:48]
                if not name:
                    raise ValueError("نام اتصال الزامی است.")
                if was_active:
                    stop_worker()
                with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix="wg-edit-", suffix=".conf", dir=DATA, delete=False) as out:
                    os.chmod(out.name, 0o600)
                    out.write(raw)
                    temp_path = Path(out.name)
                healthy, exit_ip, health_error = probe_config_details(temp_path)
                if not healthy:
                    raise ValueError("آزمون اتصال موفق نبود؛ کانفیگ و مقصد آزمون را بررسی کنید.")
                cfg = settings()
                atomic_write(target_file, raw, 0o600)
                if was_active:
                    start_worker(proxy_config(parsed, cfg))
                endpoint = parsed["peers"][0]["endpoint"]
                allowed = ", ".join(peer["allowedips"] for peer in parsed["peers"])
                stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                with db() as conn:
                    if role == "primary":
                        conn.execute("""INSERT INTO configurations(role,name,endpoint,allowed_ips,updated_at)
                            VALUES('primary',?,?,?,?) ON CONFLICT(role) DO UPDATE SET name=excluded.name,
                            endpoint=excluded.endpoint,allowed_ips=excluded.allowed_ips,updated_at=excluded.updated_at""",
                            (name, endpoint, allowed, stamp))
                        conn.execute("""INSERT INTO config_meta(id,name,endpoint,allowed_ips,updated_at,enabled)
                            VALUES(1,?,?,?,?,1) ON CONFLICT(id) DO UPDATE SET name=excluded.name,
                            endpoint=excluded.endpoint,allowed_ips=excluded.allowed_ips,updated_at=excluded.updated_at""",
                            (name, endpoint, allowed, stamp))
                    else:
                        conn.execute("UPDATE backup_profiles SET name=?,endpoint=?,allowed_ips=?,updated_at=? WHERE id=?",
                                     (name, endpoint, allowed, stamp, int(role.split("_")[1])))
                    conn.commit()
                if role == "primary":
                    save_configuration_health(role, True, exit_ip, health_error)
                else:
                    save_backup_health(int(role.split("_")[1]), True, exit_ip, health_error)
                destination = "/wireguard" if role == "primary" else "/backup"
                self.redirect(destination + "?m=" + flash("success", f"کانفیگ {name} ذخیره و آزمون شد."))
            except Exception as exc:
                if old_text is not None:
                    with contextlib.suppress(Exception):
                        atomic_write(target_file, old_text, 0o600)
                if was_active and old_proxy:
                    with contextlib.suppress(Exception):
                        start_worker(old_proxy)
                label = "اصلی" if role == "primary" else "بکاپ"
                self.render(f"ویرایش کانفیگ {label}", '<div class="notice error">' + e(exc) + '</div><a class="button secondary" href="/config/edit?role=' + role + '">بازگشت به ویرایش</a>', "wireguard" if role == "primary" else "backup")
            finally:
                if temp_path:
                    with contextlib.suppress(OSError):
                        temp_path.unlink()
            return
        if path == "/backup/upload":
            created_id = None
            target_path = None
            test_config_path = None
            try:
                raw = form.get("config", "")
                if not form.get("config__filename", "").lower().endswith(".conf"):
                    raise ValueError("یک فایل بکاپ با پسوند .conf انتخاب کنید.")
                if not isinstance(raw, str):
                    raise ValueError("متن کانفیگ معتبر نیست.")
                parsed = parse_wireguard(raw)
                existing_keys = []
                if WG_FILE.exists():
                    existing_keys.append(parse_wireguard(WG_FILE.read_text(encoding="utf-8"))["interface"]["privatekey"])
                for profile in backup_profiles():
                    existing_keys.append(parse_wireguard(config_path(backup_role(profile["id"])).read_text(encoding="utf-8"))["interface"]["privatekey"])
                if any(secrets.compare_digest(key, parsed["interface"]["privatekey"]) for key in existing_keys):
                    raise ValueError("کلید خصوصی هر کانفیگ باید مستقل باشد.")
                cfg = settings()
                name = str(form.get("name", "اتصال پشتیبان")).strip()[:48] or "اتصال پشتیبان"
                with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix="wg-backup-test-", suffix=".conf", dir=DATA, delete=False) as out:
                    os.chmod(out.name, 0o600)
                    out.write(raw)
                    test_config_path = Path(out.name)
                health_ok, exit_ip, health_error = probe_gemini_details(test_config_path)
                if not health_ok:
                    raise ValueError(f"آزمون gemini.google.com ناموفق بود: {health_error}")
                endpoint = parsed["peers"][0]["endpoint"]
                allowed = ", ".join(peer["allowedips"] for peer in parsed["peers"])
                with db() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    if conn.execute("SELECT COUNT(*) FROM backup_profiles").fetchone()[0] >= 50:
                        raise ValueError("حداکثر ۵۰ کانفیگ بکاپ پشتیبانی می‌شود.")
                    cursor = conn.execute("INSERT INTO backup_profiles(name,endpoint,allowed_ips,updated_at) VALUES(?,?,?,?)",
                                          (name, endpoint, allowed, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
                    created_id = cursor.lastrowid
                    conn.commit()
                target_path = config_path(backup_role(created_id))
                atomic_write(target_path, raw, 0o600)
                save_backup_health(created_id, True, exit_ip, health_error)
                self.redirect("/backup?m=" + flash("success", f"کانفیگ پشتیبان «{name}» افزوده و Gemini تست شد."))
            except Exception as exc:
                if created_id:
                    with db() as conn:
                        conn.execute("DELETE FROM backup_profiles WHERE id=?", (created_id,))
                        conn.commit()
                if target_path and target_path.exists() and target_path.name.startswith("wireguard-backup-"):
                    with contextlib.suppress(OSError):
                        target_path.unlink()
                self.redirect("/backup?m=" + flash("error", str(exc)))
            finally:
                if test_config_path:
                    with contextlib.suppress(OSError):
                        test_config_path.unlink()
            return
        if path == "/backup/delete":
            try:
                profile_id = int(str(form.get("id", "")))
                role = backup_role(profile_id)
                profile = backup_profile(profile_id)
                if not profile:
                    raise ValueError("کانفیگ بکاپ پیدا نشد.")
                if settings().get("active_role") == role:
                    candidates = (["primary"] if WG_FILE.exists() else []) + [backup_role(row["id"]) for row in backup_profiles() if row["id"] != profile_id]
                    replacement = next((candidate for candidate in candidates if probe_gemini_details(config_path(candidate))[0]), "")
                    if replacement:
                        _switch_role(replacement)
                    else:
                        stop_worker()
                        save_settings({"active_role": "none"})
                        with db() as conn:
                            conn.execute("UPDATE config_meta SET enabled=0 WHERE id=1")
                with contextlib.suppress(OSError):
                    config_path(role).unlink()
                with db() as conn:
                    conn.execute("DELETE FROM backup_profiles WHERE id=?", (profile_id,))
                    conn.commit()
                self.redirect("/backup?m=" + flash("success", "کانفیگ پشتیبان حذف شد."))
            except Exception as exc:
                self.redirect("/backup?m=" + flash("error", str(exc)))
            return
        if path == "/backup/toggle":
            try:
                profile_id = int(str(form.get("id", "")))
                role = backup_role(profile_id)
                if not backup_profile(profile_id):
                    raise ValueError("کانفیگ بکاپ پیدا نشد.")
                action = str(form.get("action", ""))
                if action == "start":
                    _switch_role(role)
                    with db() as conn:
                        conn.execute("INSERT INTO config_meta(id,name,endpoint,allowed_ips,updated_at,enabled) "
                                     "SELECT 1,name,endpoint,allowed_ips,updated_at,1 FROM backup_profiles WHERE id=? "
                                     "ON CONFLICT(id) DO UPDATE SET enabled=1", (profile_id,))
                        conn.commit()
                    save_backup_health(profile_id, *_active_proxy_details())
                    message = f"اتصال بکاپ «{role_title(role)}» فعال شد."
                elif action == "stop" and settings().get("active_role") == role:
                    if WG_FILE.exists():
                        _switch_role("primary")
                    else:
                        stop_worker()
                        save_settings({"active_role": "none"})
                        with db() as conn:
                            conn.execute("UPDATE config_meta SET enabled=0 WHERE id=1")
                            conn.commit()
                    message = f"اتصال بکاپ «{role_title(role)}» قطع شد."
                else:
                    raise ValueError("عملیات برای این بکاپ معتبر نیست.")
                self.redirect("/backup?m=" + flash("success", message))
            except Exception as exc:
                self.redirect("/backup?m=" + flash("error", str(exc)))
            return
        if path == "/logout":
            with db() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (auth[0],))
                conn.commit()
            self.send_response(303)
            self.send_header("Location", "/login")
            self.send_header("Set-Cookie", "wgpanel_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
            self.end_headers()
            return
        if path == "/settings":
            try:
                cfg = settings()
                bind = form.get("proxy_bind", "").strip()
                ipaddress.ip_address(bind)
                port = int(form.get("proxy_port", ""))
                username, password = form.get("proxy_user", ""), form.get("proxy_password", "")
                if not 1024 <= port <= 65535:
                    raise ValueError("پورت پروکسی باید بین 1024 و 65535 باشد.")
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
                    raise ValueError("نام کاربری پروکسی فقط می‌تواند شامل حروف، عدد و ._- باشد.")
                if not 16 <= len(password) <= 64 or any(c.isspace() for c in password):
                    raise ValueError("رمز پروکسی باید ۱۶ تا ۶۴ نویسه و بدون فاصله باشد.")
                raw_allow = form.get("proxy_allow_ips", "").strip()
                allow_items = [part.strip() for part in raw_allow.split(",") if part.strip()]
                if len(allow_items) > 64 or len(raw_allow) > 2048:
                    raise ValueError("فهرست IPهای مجاز بیش از حد بزرگ است.")
                allow_ips = ",".join(str(ipaddress.ip_network(item, strict=False)) for item in allow_items)
                token = "" if form.get("clear_telegram") == "1" else (form.get("telegram_token", "").strip() or cfg.get("telegram_token", ""))
                chat_id = "" if form.get("clear_telegram") == "1" else form.get("telegram_chat_id", "").strip()
                if token and not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{20,100}", token):
                    raise ValueError("قالب توکن ربات تلگرام معتبر نیست.")
                if chat_id and not re.fullmatch(r"-?\d{1,20}", chat_id):
                    raise ValueError("Chat ID باید عددی باشد.")
                if bool(token) != bool(chat_id):
                    raise ValueError("برای تلگرام باید هم توکن ربات و هم Chat ID وارد شود.")
                check_interval = int(form.get("check_interval_minutes", "5"))
                restart_interval = int(form.get("restart_interval_hours", "12"))
                backup_interval = int(form.get("backup_interval_days", "2"))
                if not 1 <= check_interval <= 1440:
                    raise ValueError("فاصلهٔ بررسی باید بین ۱ تا ۱۴۴۰ دقیقه باشد.")
                if not 1 <= restart_interval <= 720:
                    raise ValueError("فاصلهٔ ریستارت کلی باید بین ۱ تا ۷۲۰ ساعت باشد.")
                if not 1 <= backup_interval <= 30:
                    raise ValueError("فاصلهٔ بکاپ خودکار باید بین ۱ تا ۳۰ روز باشد.")
                old = dict(cfg)
                new = {"proxy_bind": bind, "proxy_port": str(port), "proxy_user": username,
                       "proxy_password": password, "proxy_allow_ips": allow_ips,
                       "telegram_token": token, "telegram_chat_id": chat_id,
                       "monitor_enabled": "1" if form.get("monitor_enabled") == "1" else "0",
                       "check_interval_minutes": str(check_interval),
                       "restart_interval_hours": str(restart_interval),
                       "backup_interval_days": str(backup_interval)}
                with db() as conn:
                    meta = conn.execute("SELECT enabled FROM config_meta WHERE id=1").fetchone()
                save_settings(new)
                if meta and meta["enabled"]:
                    role = settings().get("active_role", "primary")
                    active_file = config_path(role) if role != "none" else WG_FILE
                    parsed = parse_wireguard(active_file.read_text(encoding="utf-8"))
                    start_worker(proxy_config(parsed, settings()))
                restart_background_schedulers()
                ALERT_STATE.clear()
                self.redirect("/settings?m=" + flash("success", "تنظیمات پروکسی ذخیره شد."))
            except Exception as exc:
                if 'old' in locals():
                    save_settings(old)
                    restart_background_schedulers()
                    with db() as conn:
                        meta = conn.execute("SELECT enabled FROM config_meta WHERE id=1").fetchone()
                    if meta and meta["enabled"]:
                        with contextlib.suppress(Exception):
                            role = settings().get("active_role", "primary")
                            active_file = config_path(role) if role != "none" else WG_FILE
                            parsed = parse_wireguard(active_file.read_text(encoding="utf-8"))
                            start_worker(proxy_config(parsed, settings()))
                saved = settings()
                for key in ("proxy_bind", "proxy_port", "proxy_user", "proxy_allow_ips", "telegram_chat_id",
                            "check_interval_minutes", "restart_interval_hours", "backup_interval_days"):
                    saved[key] = str(form.get(key, saved.get(key, "")))
                saved["monitor_enabled"] = "1" if form.get("monitor_enabled") == "1" else "0"
                self.render("تنظیمات", panel.settings_page(saved, auth[1], "رمز و توکن جدید را دوباره وارد کنید."),
                            "settings", ("error", str(exc)))
            return
        if path == "/upload":
            try:
                raw = form.get("config", "")
                if not form.get("config__filename") or not form["config__filename"].lower().endswith(".conf"):
                    raise ValueError("یک فایل با پسوند .conf انتخاب کنید.")
                parsed = parse_wireguard(raw)
                for profile in backup_profiles():
                    backup_cfg = parse_wireguard(config_path(backup_role(profile["id"])).read_text(encoding="utf-8"))
                    if secrets.compare_digest(parsed["interface"]["privatekey"], backup_cfg["interface"]["privatekey"]):
                        raise ValueError("کلید خصوصی اصلی باید با تمام بکاپ‌ها متفاوت باشد.")
                name = form.get("name", "").strip()[:48]
                if not name:
                    raise ValueError("نام اتصال الزامی است.")
                test_ip = form.get("test_ip", "").strip()
                test_port = int(form.get("test_port", ""))
                if not 1 <= test_port <= 65535 or not test_target_allowed(parsed, test_ip):
                    raise ValueError("مقصد آزمون باید یک IP معتبر داخل AllowedIPs باشد.")
                cfg = settings()
                with temporary_worker(parsed, cfg) as local_port:
                    socks_connect(local_port, cfg["proxy_user"], cfg["proxy_password"], test_ip, test_port)
                    tested_exit_ip = ""
                    with contextlib.suppress(Exception):
                        tested_exit_ip = query_exit_ip(local_port, cfg["proxy_user"], cfg["proxy_password"])
                old_wg = WG_FILE.read_text(encoding="utf-8") if WG_FILE.exists() else None
                old_proxy = PROXY_FILE.read_text(encoding="utf-8") if PROXY_FILE.exists() else None
                with db() as conn:
                    previous = conn.execute("SELECT * FROM config_meta WHERE id=1").fetchone()
                was_running = bool(previous and previous["enabled"])
                atomic_write(WG_FILE, raw, 0o600)
                try:
                    start_worker(proxy_config(parsed, cfg))
                except Exception:
                    if old_wg is not None:
                        atomic_write(WG_FILE, old_wg, 0o600)
                    else:
                        with contextlib.suppress(OSError):
                            WG_FILE.unlink()
                    if old_proxy is not None and was_running:
                        with contextlib.suppress(Exception):
                            start_worker(old_proxy)
                    raise
                endpoint = parsed["peers"][0]["endpoint"]
                allowed = ", ".join(peer["allowedips"] for peer in parsed["peers"])
                with db() as conn:
                    conn.execute("INSERT INTO config_meta(id,name,endpoint,allowed_ips,updated_at,enabled) VALUES(1,?,?,?,?,1) ON CONFLICT(id) DO UPDATE SET name=excluded.name,endpoint=excluded.endpoint,allowed_ips=excluded.allowed_ips,updated_at=excluded.updated_at,enabled=1",
                                 (name, endpoint, allowed, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
                    conn.execute("""INSERT INTO configurations(role,name,endpoint,allowed_ips,updated_at)
                        VALUES('primary',?,?,?,?) ON CONFLICT(role) DO UPDATE SET name=excluded.name,
                        endpoint=excluded.endpoint,allowed_ips=excluded.allowed_ips,updated_at=excluded.updated_at""",
                        (name, endpoint, allowed, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
                    conn.execute("UPDATE settings SET value=? WHERE key='test_ip'", (test_ip,))
                    conn.execute("UPDATE settings SET value=? WHERE key='test_port'", (str(test_port),))
                    conn.execute("UPDATE settings SET value='primary' WHERE key='active_role'")
                    conn.commit()
                if tested_exit_ip:
                    LIVE_TESTS["exit_ip"] = tested_exit_ip
                save_configuration_health("primary", True, tested_exit_ip)
                self.redirect("/?m=" + flash("success", "آزمون اتصال موفق بود و پروکسی فعال شد."))
            except Exception as exc:
                self.render("اتصال WireGuard", '<div class="notice error">' + e(exc) + '</div><a class="button secondary" href="/wireguard">بازگشت</a>', "wireguard")
            return
        if path == "/toggle":
            destination = "/" if form.get("origin") == "home" else "/wireguard"
            action = form.get("action")
            try:
                with db() as conn:
                    meta = conn.execute("SELECT * FROM config_meta WHERE id=1").fetchone()
                if not meta:
                    raise ValueError("ابتدا یک فایل کانفیگ اضافه کنید.")
                if action == "stop":
                    stop_worker()
                    role = settings().get("active_role", "primary")
                    if role == "primary":
                        save_configuration_health(role, False, "", "اتصال به‌صورت دستی متوقف شد")
                    elif role.startswith("backup_"):
                        save_backup_health(int(role.split("_")[1]), False, "", "اتصال به‌صورت دستی متوقف شد")
                    with db() as conn:
                        conn.execute("UPDATE config_meta SET enabled=0 WHERE id=1")
                        conn.commit()
                    msg = "اتصال پروکسی قطع شد."
                elif action == "start":
                    role = settings().get("active_role", "primary")
                    if role == "none":
                        role = "primary"
                    active_file = config_path(role)
                    parsed = parse_wireguard(active_file.read_text(encoding="utf-8"))
                    start_worker(proxy_config(parsed, settings()))
                    save_settings({"active_role": role})
                    health = _active_proxy_details()
                    if role == "primary":
                        save_configuration_health(role, *health)
                    else:
                        save_backup_health(int(role.split("_")[1]), *health)
                    with db() as conn:
                        conn.execute("UPDATE config_meta SET enabled=1 WHERE id=1")
                        conn.commit()
                    msg = "پروکسی فعال شد."
                else:
                    raise ValueError("عملیات معتبر نیست.")
                self.redirect(destination + "?m=" + flash("success", msg))
            except Exception as exc:
                self.redirect(destination + "?m=" + flash("error", str(exc)))
            return
        if path == "/delete-config":
            active = settings().get("active_role", "primary")
            if active == "primary":
                stop_worker()
            with contextlib.suppress(OSError):
                WG_FILE.unlink()
            if active == "primary":
                with contextlib.suppress(OSError):
                    PROXY_FILE.unlink()
            with db() as conn:
                if active == "primary":
                    conn.execute("DELETE FROM config_meta WHERE id=1")
                conn.execute("DELETE FROM configurations WHERE role='primary'")
                conn.execute("DELETE FROM configuration_health WHERE role='primary'")
                if active == "primary":
                    conn.execute("UPDATE settings SET value='none' WHERE key='active_role'")
                conn.commit()
            self.redirect("/wireguard?m=" + flash("success", "کانفیگ حذف شد."))
            return
        self.send_error(404)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_limit = threading.BoundedSemaphore(32)

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(10)
        return request, address

    def process_request(self, request, client_address):
        if not self.request_limit.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.request_limit.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.request_limit.release()


class SocketServer(Server):
    address_family = socket.AF_UNIX

    def server_bind(self):
        path = Path(self.server_address)
        if path.is_socket():
            path.unlink()
        socketserver.TCPServer.server_bind(self)
        # Caddy mounts the private socket volume read-only.
        path.chmod(0o666)
        self.server_name, self.server_port = "localhost", 0

    def get_request(self):
        request, _ = super().get_request()
        return request, ("127.0.0.1", 0)


def main() -> None:
    global USAGE
    recover_interrupted_restore()
    init_store()
    USAGE = UsageStore(DB)
    load_saved_worker()
    bind = os.environ.get("PANEL_BIND", "127.0.0.1")
    port = int(os.environ.get("PANEL_PORT", "8080"))
    try:
        if ipaddress.ip_address(bind).version != 4:
            raise ValueError("PANEL_BIND currently supports IPv4 addresses only")
        if not 1024 <= port <= 65535:
            raise ValueError("PANEL_PORT must be between 1024 and 65535")
    except ValueError as exc:
        raise SystemExit(f"Invalid panel bind address or port: {exc}")
    path = os.environ.get("PANEL_SOCKET")
    server = SocketServer(path, Handler) if path else Server((bind, port), Handler)
    print(f"WireGate panel listening on {server.server_address}", flush=True)
    start_background_services()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if MONITOR:
            MONITOR.stop()
        if BACKUP_SCHEDULER:
            BACKUP_SCHEDULER.stop()
        TELEGRAM_STOP.set()
        EXIT_IP_REFRESH.set()
        stop_worker()


if __name__ == "__main__":
    main()
