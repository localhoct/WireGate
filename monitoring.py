"""Client access control, connection accounting, and scheduled health checks."""
from __future__ import annotations

import contextlib
import ipaddress
import http.client
import json
import mimetypes
import secrets
import select
import socket
import socketserver
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


class UsageStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.retired = False
        self.lock = threading.Lock()

    def retire(self) -> None:
        # Drain the current writer and prevent late relays reaching a restored DB.
        with self.lock:
            self.retired = True

    def record(self, client_ip: str, up: int, down: int, connections: int = 1) -> None:
        day = datetime.now(timezone.utc).date().isoformat()
        with self.lock:
            if self.retired:
                return
            self._record(day, client_ip, up, down, connections)

    def _record(self, day: str, client_ip: str, up: int, down: int, connections: int) -> None:
        with contextlib.closing(sqlite3.connect(self.db_path, timeout=10)) as conn:
            conn.execute("""INSERT INTO daily_usage(day,client_ip,bytes_up,bytes_down,connections)
                VALUES(?,?,?,?,?) ON CONFLICT(day,client_ip) DO UPDATE SET
                bytes_up=bytes_up+excluded.bytes_up, bytes_down=bytes_down+excluded.bytes_down,
                connections=connections+excluded.connections""", (day, client_ip, up, down, connections))
            conn.execute("DELETE FROM daily_usage WHERE day < date('now','-89 day')")
            conn.commit()

    def totals(self, days: int = 1) -> list[tuple]:
        days = max(1, min(int(days), 90))
        with contextlib.closing(sqlite3.connect(self.db_path, timeout=10)) as conn:
            return conn.execute("""SELECT day,client_ip,bytes_up,bytes_down,connections
                FROM daily_usage WHERE day >= date('now', ?) ORDER BY day DESC, client_ip""",
                (f"-{days - 1} day",)).fetchall()


class MeteredProxy:
    """TCP allowlist gateway in front of a loopback-only wireproxy SOCKS listener."""
    def __init__(self, bind: str, port: int, upstream_port: int, allowed: str, usage: UsageStore):
        self.bind, self.port, self.upstream_port = bind, port, upstream_port
        self.networks = [ipaddress.ip_network(part.strip(), strict=False)
                         for part in allowed.split(",") if part.strip()]
        self.usage = usage
        self.lock = threading.Lock()
        self.active: dict[int, str] = {}
        self.server = None
        self.thread = None

    def allowed(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not self.networks:
            return ip.is_loopback
        return any(ip.version == net.version and ip in net for net in self.networks)

    def start(self) -> None:
        owner = self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                client = self.request
                client_ip = self.client_address[0].split("%", 1)[0]
                if not owner.allowed(client_ip):
                    return
                try:
                    upstream = socket.create_connection(("127.0.0.1", owner.upstream_port), timeout=5)
                except OSError:
                    return
                upstream.settimeout(300)
                client.settimeout(300)
                key = id(self)
                with owner.lock:
                    owner.active[key] = client_ip
                up = down = 0
                sockets = [client, upstream]
                try:
                    while True:
                        if not sockets:
                            break
                        readable, _, exceptional = select.select(sockets, [], sockets, 300)
                        if exceptional or not readable:
                            break
                        for source in readable:
                            try:
                                chunk = source.recv(65536)
                            except OSError:
                                chunk = b""
                            target = upstream if source is client else client
                            if not chunk:
                                sockets.remove(source)
                                try:
                                    target.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass
                                continue
                            try:
                                target.sendall(chunk)
                            except OSError:
                                return
                            if source is client:
                                up += len(chunk)
                            else:
                                down += len(chunk)
                finally:
                    with owner.lock:
                        owner.active.pop(key, None)
                    owner.usage.record(client_ip, up, down)
                    upstream.close()
        class ThreadingServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
            request_limit = threading.BoundedSemaphore(48)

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
        if ipaddress.ip_address(self.bind).version == 6:
            class IPv6Server(ThreadingServer):
                address_family = socket.AF_INET6
            server_class = IPv6Server
        else:
            server_class = ThreadingServer
        self.server = server_class((self.bind, self.port), Handler, bind_and_activate=True)
        self.thread = threading.Thread(target=self.server.serve_forever, name="wiregate-proxy-gateway", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(timeout=3)
            self.thread = None

    def status(self) -> dict:
        with self.lock:
            counts: dict[str, int] = {}
            for ip in self.active.values():
                counts[ip] = counts.get(ip, 0) + 1
            clients = [{"ip": ip, "connections": count} for ip, count in sorted(counts.items())]
            return {"connections": len(self.active), "users": len(clients), "ips": len(clients), "clients": clients}


def telegram_api(token: str, method: str, payload: dict, timeout: float = 5) -> dict:
    if not token:
        return {"ok": False}
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
        if response.status != 200 or not data.get("ok"):
            raise RuntimeError(f"Telegram API method {method} failed")
        return data


def telegram_send(token: str, chat_id: str, message: str, timeout: float = 5,
                  keyboard: dict | None = None) -> None:
    if not token or not chat_id:
        return
    payload = {"chat_id": chat_id, "text": message, "parse_mode": "HTML", "disable_web_page_preview": True}
    if keyboard:
        payload["reply_markup"] = keyboard
    telegram_api(token, "sendMessage", payload, timeout)


def telegram_send_document(token: str, chat_id: str, path: Path, caption: str = "", timeout: float = 120) -> None:
    boundary = "----WireGate" + secrets.token_hex(16)
    filename = path.name.replace('"', "_")
    mime = mimetypes.guess_type(filename)[0] or "application/zip"
    fields = [f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat_id}\r\n"]
    if caption:
        fields.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{caption}\r\n")
    fields.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\nContent-Type: {mime}\r\n\r\n")
    prefix = "".join(fields).encode("utf-8")
    suffix = f"\r\n--{boundary}--\r\n".encode()
    connection = http.client.HTTPSConnection("api.telegram.org", timeout=timeout)
    try:
        connection.putrequest("POST", f"/bot{token}/sendDocument")
        connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        connection.putheader("Content-Length", str(len(prefix) + path.stat().st_size + len(suffix)))
        connection.endheaders()
        connection.send(prefix)
        with path.open("rb") as source:
            while chunk := source.read(64 * 1024):
                connection.send(chunk)
        connection.send(suffix)
        response = connection.getresponse()
        result = json.loads(response.read().decode("utf-8"))
        if response.status != 200 or not result.get("ok"):
            raise RuntimeError("Telegram document upload failed")
    finally:
        connection.close()


def telegram_updates(token: str, offset: int, timeout: float = 30) -> list[dict]:
    if not token:
        return []
    url = f"https://api.telegram.org/bot{token}/getUpdates?offset={offset}&timeout=25"
    with urllib.request.urlopen(url, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    return data.get("result", []) if data.get("ok") else []


def telegram_set_commands(token: str) -> None:
    telegram_api(token, "setMyCommands", {"commands": [
        {"command": "start", "description": "نمای کلی WireGate"},
        {"command": "ssl", "description": "زمان باقی‌مانده تا تمدید گواهی پنل"},
        {"command": "panel", "description": "باز کردن پنل در تلگرام"},
        {"command": "status", "description": "وضعیت تونل‌ها و پروکسی"},
        {"command": "configs", "description": "وضعیت اصلی و بکاپ"},
        {"command": "test", "description": "آزمون Gemini روی مسیر فعال"},
        {"command": "volume", "description": "مصرف امروز"},
        {"command": "usage", "description": "مصرف ۷ روز اخیر بر اساس IP"},
        {"command": "backup", "description": "ارسال نسخه پشتیبان کامل پنل"},
        {"command": "help", "description": "راهنمای فرمان‌ها"},
    ]})


def telegram_answer_callback(token: str, callback_id: str, text: str = "") -> None:
    telegram_api(token, "answerCallbackQuery", {"callback_query_id": callback_id, "text": text})


class Monitor:
    """Runs a supplied check every 5 minutes and a supplied restart every 12 hours."""
    def __init__(self, check, restart, interval: int = 300, restart_interval: int = 43200):
        self.check = check
        self.restart = restart
        self.interval = interval
        self.restart_interval = restart_interval
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="wiregate-monitor", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread is not threading.current_thread():
            self.thread.join(timeout=3)

    def _run(self) -> None:
        next_check = time.monotonic() + self.interval
        next_restart = time.monotonic() + self.restart_interval
        while not self.stop_event.is_set():
            now = time.monotonic()
            if now >= next_restart:
                try:
                    self.restart()
                except Exception as exc:
                    print(f"[monitor] scheduled restart failed: {type(exc).__name__}", flush=True)
                next_restart = now + self.restart_interval
            if now >= next_check:
                try:
                    self.check()
                except Exception as exc:
                    print(f"[monitor] scheduled check failed: {type(exc).__name__}", flush=True)
                next_check = now + self.interval
            wake = min(next_check, next_restart) - time.monotonic()
            self.stop_event.wait(max(1, min(wake, 30)))


class BackupScheduler:
    def __init__(self, callback, interval: int):
        self.callback = callback
        self.interval = interval
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="wiregate-backup", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread is not threading.current_thread():
            self.thread.join(timeout=3)

    def _run(self) -> None:
        while not self.stop_event.wait(self.interval):
            try:
                self.callback()
            except Exception as exc:
                print(f"[backup] scheduled backup failed: {type(exc).__name__}", flush=True)
