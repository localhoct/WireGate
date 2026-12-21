"""Lifecycle regressions using disposable SQLite state and simulated workers."""
import base64
import io
import zipfile
import secrets
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

import app


class PanelTests(unittest.TestCase):
    def setUp(self):
        data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(
            app, DATA=data, DB=data / "panel.sqlite3", WG_FILE=data / "wireguard.conf",
            PROXY_FILE=data / "wireproxy.conf", BACKUP_WG_FILE=data / "legacy.conf",
            ADMIN_MARKER=data / ".admin-initialized", INITIAL_PASSWORD_FILE=data / "seed",
            WORKER=None, GATEWAY=None, WORKER_GENERATION=0, MONITOR_FAILURES=0,
            USAGE=None, LIVE_TESTS={}, FLASH={}, MONITOR=None, BACKUP_SCHEDULER=None, ALERT_STATE={}, WORKER_STARTED=0,
        ))
        self.password = secrets.token_hex(16)
        app.INITIAL_PASSWORD_FILE.write_text(self.password)
        app.init_store()
        app.USAGE = app.UsageStore(app.DB)
        with app.db() as conn:
            conn.execute("INSERT INTO config_meta VALUES(1,'primary','','','',1)")
            conn.execute("INSERT INTO backup_profiles(name,endpoint,allowed_ips,updated_at) VALUES('B','','','')")
        for role in ("primary", "backup_1"):
            key = base64.b64encode(secrets.token_bytes(32)).decode()
            public = base64.b64encode(secrets.token_bytes(32)).decode()
            host = role.replace("_", "-")
            app.config_path(role).write_text(
                f"[Interface]\nPrivateKey = {key}\nAddress = 10.1.1.1/32\n"
                f"[Peer]\nPublicKey = {public}\nEndpoint = {host}.invalid:1234\nAllowedIPs = 0.0.0.0/0\n")
        self.start = self.enterContext(patch.object(app, "start_worker", side_effect=self.launch))
        self.health = self.enterContext(patch.object(app, "_active_proxy_details", return_value=(True, "", "")))
        self.live = self.enterContext(patch.object(app, "test_gemini_tunnel", return_value=(True, "ok")))
        self.probe = self.enterContext(patch.object(app, "probe_gemini_details", return_value=(True, "", "ok")))
        self.enterContext(patch.object(app, "telegram_send"))
        app._switch_role("primary")
        self.start.reset_mock()

    def launch(self, text):
        app.stop_worker()
        app.PROXY_FILE.write_text(text)
        app.WORKER = Mock()
        app.WORKER.poll.return_value = None
        app.GATEWAY = Mock(upstream_port=1234)
        app.GATEWAY.status.return_value = {"clients": [], "connections": 0, "ips": 0, "users": 0}

    def assert_role(self, role):
        self.assertEqual(app.settings()["active_role"], role)
        self.assertIn(role.replace("_", "-") + ".invalid:", app.PROXY_FILE.read_text())

    def test_manual_stop_survives_restart(self):
        app.stop_worker()
        with app.db() as conn:
            conn.execute("UPDATE config_meta SET enabled=0")
        app.monitor_restart()
        self.start.assert_not_called()

    def test_restart_during_switch(self):
        with ThreadPoolExecutor(1) as pool:
            def restart():
                pool.submit(app.monitor_restart).result(timeout=2)
                return True, "", ""
            self.health.side_effect = restart
            app._switch_role("backup_1")
        self.assert_role("backup_1")
        self.start.assert_called_once()

    def test_failed_live_candidate_restores_worker(self):
        self.live.return_value = False, "timeout"
        with self.assertRaises(RuntimeError):
            app._switch_role("backup_1", automatic=True)
        self.assert_role("primary")
        self.assertFalse(app.backup_profile(1)["connected"])

    def test_stale_failure_ignored(self):
        def slow(*args):
            app._switch_role("backup_1")
            return False, "timeout"
        self.live.side_effect = slow
        app.monitor_check()
        self.assert_role("backup_1")
        self.assertEqual(app.MONITOR_FAILURES, 0)
        self.assertTrue(app.configuration_health("primary")["connected"])

    def test_overlapping_checks_count_once(self):
        entered = threading.Event()
        resume = threading.Event()

        def slow(*args):
            entered.set()
            self.assertTrue(resume.wait(3))
            return False, "timeout"

        self.live.side_effect = slow
        with ThreadPoolExecutor(1) as pool:
            check = pool.submit(app.monitor_check)
            try:
                self.assertTrue(entered.wait(2))
                app.monitor_check()
            finally:
                resume.set()
            check.result()
        self.live.assert_called_once()
        self.assertEqual(app.MONITOR_FAILURES, 1)
        self.start.assert_not_called()

    def test_failed_settings_restore_schedule(self):
        self.start.side_effect = RuntimeError("startup failed")
        form = dict(app.settings(), check_interval_minutes="19")
        handler = Mock()
        try:
            app.Handler.handle_action(handler, "/settings", form, ("", ""))
            handler.render.assert_called_once()
            self.assertEqual(app.settings()["check_interval_minutes"], "5")
            self.assertEqual(app.MONITOR.interval, 300)
        finally:
            if app.MONITOR:
                app.MONITOR.stop()

    def test_fifth_login_success_clears_attempts(self):
        for _ in range(4):
            self.assertFalse(app.authenticate("127.0.0.1", "incorrect"))
        for _ in range(2):
            self.assertTrue(app.authenticate("127.0.0.1", self.password))

    def test_five_failures_still_block(self):
        for _ in range(5):
            self.assertFalse(app.authenticate("127.0.0.1", "incorrect"))
        self.assertFalse(app.authenticate("127.0.0.1", self.password))

    def test_automatic_failover_and_recovery(self):
        self.live.side_effect = [(False, "timeout")] * 3 + [(True, "ok")] * 3
        app.monitor_check()
        self.assert_role("primary")
        app.monitor_check()
        self.assert_role("backup_1")
        app.monitor_check()
        self.assert_role("primary")

    def test_manual_backup_stays_selected(self):
        app._switch_role("backup_1")
        app.monitor_check()
        self.probe.assert_not_called()
        self.assert_role("backup_1")

    def archive(self):
        app.save_settings({"telegram_token": "dummy", "telegram_chat_id": "42"})
        received = []
        with patch.object(app, "telegram_send_document",
                          side_effect=lambda token, chat, path, caption: received.append(path.read_bytes())):
            app.send_panel_backup()
        return received[0]

    def test_backup_only_includes_managed_state(self):
        (app.DATA / "unrelated").write_text("dummy")
        with zipfile.ZipFile(io.BytesIO(self.archive())) as archive:
            self.assertEqual(set(archive.namelist()), {
                "panel/app.py", "panel/monitoring.py", "panel/panel.py", "panel/static/app.js", "panel/static/style.css",
                "data/panel.sqlite3", "data/wireguard.conf", "data/wireguard-backup-1.conf",
            })

    def test_restore_rejects_malformed_numbered_profile_before_stop(self):
        damaged = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(self.archive())) as source, zipfile.ZipFile(damaged, "w") as dest:
            for name in source.namelist():
                dest.writestr(name, b"broken" if name.endswith("backup-1.conf") else source.read(name))
        worker = app.WORKER
        with self.assertRaises(ValueError):
            app.restore_panel_data(damaged.getvalue())
        self.assertIs(app.WORKER, worker)
        self.assert_role("primary")

    def test_restore_failure_rolls_back_files_and_database(self):
        archive = self.archive()
        app.save_settings({"test_port": "444"})
        changed = app.WG_FILE.read_text().replace("primary.invalid", "changed.invalid")
        app.WG_FILE.write_text(changed)
        unrelated = app.DATA / "unrelated"
        unrelated.write_text("unchanged")
        with patch.object(app, "init_store", side_effect=OSError("interrupted")), \
                patch.object(app, "restart_background_schedulers"):
            with self.assertRaises(OSError):
                app.restore_panel_data(archive)
        self.assertEqual(app.settings()["test_port"], "444")
        self.assertEqual(app.WG_FILE.read_text(), changed)
        self.assertIn("changed.invalid", app.PROXY_FILE.read_text())
        self.assertEqual(unrelated.read_text(), "unchanged")
        self.assertFalse((app.DATA / ".restore-previous").exists())

    def test_recover_after_interrupted_restore(self):
        previous = app.DATA / ".restore-previous"
        previous.mkdir()
        original = app.WG_FILE.read_bytes()
        for path in app._managed_files(app.DATA):
            (previous / path.name).write_bytes(path.read_bytes())
        (previous / "ready").touch()
        app.DB.unlink()
        app.WG_FILE.write_text("partial")
        app.recover_interrupted_restore()
        self.assertEqual(app.WG_FILE.read_bytes(), original)
        self.assert_role("primary")

    def test_restore_retires_old_usage_and_clears_sessions(self):
        with app.db() as conn:
            conn.execute("INSERT INTO sessions VALUES('test','test',9999999999)")
        old = app.USAGE
        archive = self.archive()
        with patch.object(app, "restart_background_schedulers"):
            app.restore_panel_data(archive)
        old.record("192.0.2.1", 1, 2)
        self.assertEqual(app.USAGE.totals(), [])
        with app.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 0)

    def test_restore_during_probe_does_not_replace_data(self):
        archive = self.archive()
        worker = app.WORKER
        with app.CHECK_LOCK, self.assertRaises(RuntimeError):
            app.restore_panel_data(archive)
        self.assertIs(app.WORKER, worker)

    def test_editor_redacts_and_preserves_keys(self):
        shared = base64.b64encode(secrets.token_bytes(32)).decode()
        raw = app.WG_FILE.read_text() + f"PresharedKey = {shared}\n"
        private = app.parse_wireguard(raw)["interface"]["privatekey"]
        masked = app.editor_text(raw)
        self.assertNotIn(private, masked)
        self.assertNotIn(shared, masked)
        self.assertEqual(app.resolve_editor_keys(masked, raw), raw)
        replacement = base64.b64encode(secrets.token_bytes(32)).decode()
        updated = app.resolve_editor_keys(masked.replace("<keep-private-key>", replacement), raw)
        self.assertEqual(app.parse_wireguard(updated)["interface"]["privatekey"], replacement)

    def test_launch_retries_early_exit(self):
        dead, live = Mock(), Mock()
        dead.poll.return_value = 1
        live.poll.return_value = None
        with patch.object(app.subprocess, "Popen", side_effect=[dead, live]) as spawn, \
                patch.object(app.socket, "create_connection"):
            proc, port = app._launch_local("BindAddress = 127.0.0.1:1", app.PROXY_FILE, check=False)
        self.assertIs(proc, live)
        self.assertEqual(spawn.call_count, 2)
        self.assertIn(f"127.0.0.1:{port}", app.PROXY_FILE.read_text())

    def test_usage_page_has_no_inline_script_or_style(self):
        app.USAGE.record("192.0.2.1", 10, 30)
        handler = Mock(path="/usage")
        with patch.object(app, "session", return_value=("unused", "unused")):
            app.Handler.render_panel(handler, "/usage")
        body = handler.render.call_args.args[1]
        self.assertIn('value="75.00"', body)
        self.assertNotIn("onchange=", body)
        self.assertNotIn("style=", body)

    def test_probe_disallowed_target_returns_tuple(self):
        app.save_settings({"test_ip": "::1"})
        ok, address, error = app.probe_config_details(app.WG_FILE)
        self.assertFalse(ok)
        self.assertEqual(address, "")
        self.assertIn("AllowedIPs", error)

    def test_restore_cannot_overlap_telegram_upload(self):
        archive = self.archive()
        entered, resume = threading.Event(), threading.Event()

        def upload(*args):
            entered.set()
            resume.wait(3)

        with patch.object(app, "telegram_send_document", side_effect=upload), ThreadPoolExecutor(1) as pool:
            call = pool.submit(app.send_panel_backup)
            try:
                self.assertTrue(entered.wait(2))
                with self.assertRaises(RuntimeError):
                    app.restore_panel_data(archive)
            finally:
                resume.set()
            call.result()

    def test_stale_telegram_update_discarded(self):
        app.save_settings({"telegram_token": "dummy", "telegram_chat_id": "42"})

        def updates(*args):
            app.save_settings({"telegram_chat_id": "43"})
            app.TELEGRAM_STOP.set()
            return [{"update_id": 1, "message": {"chat": {"id": 42}, "text": "/backup"}}]

        with patch.object(app, "TELEGRAM_STOP", threading.Event()), patch.object(app, "telegram_set_commands"), \
                patch.object(app, "telegram_updates", side_effect=updates), patch.object(app, "send_panel_backup") as send:
            app.telegram_poll()
            send.assert_not_called()

    def test_concurrent_backup_limit(self):
        with app.db() as conn:
            conn.executemany("INSERT INTO backup_profiles(name,endpoint,allowed_ips,updated_at) VALUES(?,'','','')",
                             [(str(i),) for i in range(2, 50)])
        for i in range(2, 50):
            app.config_path(app.backup_role(i)).write_text(self.new_config())

        def upload(name):
            request = Mock()
            form = {"name": name, "config": self.new_config(), "config__filename": "test.conf"}
            app.Handler.handle_action(request, "/backup/upload", form, ("", ""))

        barrier = threading.Barrier(2)
        def probe(path):
            barrier.wait(timeout=3)
            return True, "", "ok"

        self.probe.side_effect = probe
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(upload, ["first", "second"]))
        self.assertEqual(len(app.backup_profiles()), 50)
        self.assertEqual(len(list(app.DATA.glob("wireguard-backup-*.conf"))), 50)

    def new_config(self):
        raw = app.WG_FILE.read_text()
        return raw.replace(app.parse_wireguard(raw)["interface"]["privatekey"],
                           base64.b64encode(secrets.token_bytes(32)).decode())

    def test_dashboard_uses_active_backup_and_distinguishes_health(self):
        with app.db() as conn:
            conn.execute("UPDATE config_meta SET endpoint='primary.invalid:1234'")
            conn.execute("UPDATE backup_profiles SET endpoint='secondary.invalid:1234',name='second'")
        app._switch_role("backup_1")
        state = app.dashboard_state()
        self.assertIn("second", state["name"])
        self.assertEqual(state["endpoint"], "secondary.invalid:1234")
        self.assertTrue(state["running"])
        self.assertIn("انجام نشده", state["health"])
        app.remember_gemini(False)
        self.assertIn("ناموفق", app.dashboard_state()["health"])
        app.stop_worker()
        self.assertFalse(app.dashboard_state()["running"])
        self.assertEqual(app.dashboard_state()["checked"], "")

    def test_dashboard_rejects_outdated_stop(self):
        app._switch_role("backup_1")
        handler = Mock()
        app.Handler.handle_action(handler, "/toggle", {"action": "stop", "expected": "primary"}, ("", ""))
        self.assertTrue(app.worker_running())
        handler.redirect.assert_called_once()

    def test_dashboard_escapes_text_and_keeps_logout(self):
        with app.db() as conn:
            conn.execute("UPDATE backup_profiles SET name='<script>bad()</script>'")
        app._switch_role("backup_1")
        body = app.panel.overview(app.dashboard_state(), [], [], "csrf")
        html = app.page("overview", body, csrf="csrf").decode()
        self.assertNotIn("<script>bad()", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn('action="/logout"', html)
        self.assertIn('aria-current="page"', html)
        self.assertIn('dir="rtl"', html)

    def test_mini_app_is_opt_in_and_private(self):
        app.save_settings({"telegram_token": "dummy", "telegram_chat_id": "42"})
        with patch.dict(app.os.environ, TELEGRAM_WEBAPP_URL="https://panel.example", PANEL_SECURE_COOKIE="1"):
            self.assertEqual(app.telegram_keyboard()["inline_keyboard"][0][0]["web_app"],
                             {"url": "https://panel.example/"})
            app.os.environ["TELEGRAM_WEBAPP_URL"] = "https://panel.example:18080"
            self.assertEqual(app.mini_app_url(), "https://panel.example:18080/")
            app.save_settings({"telegram_chat_id": "-42"})
            self.assertNotIn("web_app", str(app.telegram_keyboard()))
            app.save_settings({"telegram_chat_id": "42"})
            app.os.environ["PANEL_SECURE_COOKIE"] = "0"
            self.assertNotIn("web_app", str(app.telegram_keyboard()))
            app.os.environ["PANEL_SECURE_COOKIE"] = "1"
            for value in ("", "http://panel.example", "https://admin@panel.example",
                          "https://panel.example/?secret=1", "https://panel.example/path", "https://localhost"):
                app.os.environ["TELEGRAM_WEBAPP_URL"] = value
                self.assertNotIn("web_app", str(app.telegram_keyboard()))

    def test_panel_command_only_replies_to_configured_chat(self):
        app.save_settings({"telegram_token": "dummy", "telegram_chat_id": "42"})

        def updates(*args):
            app.TELEGRAM_STOP.set()
            return [{"update_id": i, "message": {"chat": {"id": i}, "text": "/panel"}} for i in (41, 42)]

        with patch.dict(app.os.environ, TELEGRAM_WEBAPP_URL="https://panel.example", PANEL_SECURE_COOKIE="1"), \
                patch.object(app, "TELEGRAM_STOP", threading.Event()), patch.object(app, "telegram_set_commands"), \
                patch.object(app, "telegram_updates", side_effect=updates):
            app.telegram_poll()
            app.telegram_send.assert_called_once()
            self.assertEqual(app.telegram_send.call_args.args[1], "42")
            keyboard = app.telegram_send.call_args.kwargs["keyboard"]
            self.assertEqual(keyboard["inline_keyboard"][0][0]["web_app"]["url"], "https://panel.example/")

    def ssl_fixture(self):
        app.save_settings({"telegram_token": "dummy", "telegram_chat_id": "42"})
        self.enterContext(patch.dict(app.os.environ, TELEGRAM_WEBAPP_URL="https://panel.example:18080",
                                    PANEL_SECURE_COOKIE="1"))
        self.clock = self.enterContext(patch.object(app.time, "time", return_value=1800000000))
        self.expiry = self.enterContext(patch.object(app, "certificate_expiry", return_value=1800000000))

    def test_ssl_thresholds_restart_and_renewal(self):
        self.ssl_fixture()
        for index, days in enumerate((31, 30, 14, 7, 3, 1, 0)):
            self.clock.return_value = self.expiry.return_value - days * 86400
            app.check_certificate(notify=True)
            app.init_store()
            app.check_certificate(notify=True)
            self.assertEqual(app.telegram_send.call_count, index)
        self.expiry.return_value += 90 * 86400
        app.check_certificate(notify=True)
        self.assertEqual(app.telegram_send.call_count, 6)
        self.clock.return_value += 60 * 86400
        app.check_certificate(notify=True)
        self.assertEqual(app.telegram_send.call_count, 7)

    def test_ssl_retry_and_cached_deadline(self):
        self.ssl_fixture()
        self.expiry.return_value += 6 * 86400
        app.telegram_send.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            app.check_certificate(notify=True)
        self.assertNotIn("ssl_last_reminder", app.settings())
        app.telegram_send.side_effect = None
        self.expiry.side_effect = OSError
        app.check_certificate(notify=True)
        self.assertIn("آخرین گواهی", app.telegram_send.call_args.args[2])
        self.assertIn("ssl_last_reminder", app.settings())

    def test_ssl_command_does_not_consume_notification(self):
        self.ssl_fixture()
        self.expiry.return_value += 2 * 86400
        self.assertIn("۲ روز", app.telegram_report("ssl"))
        app.telegram_send.assert_not_called()
        app.check_certificate(notify=True)
        app.telegram_send.assert_called_once()
        self.assertEqual(app.telegram_send.call_args.args[1], "42")

    def test_ssl_skips_group(self):
        self.ssl_fixture()
        app.save_settings({"telegram_chat_id": "-42"})
        app.check_certificate(notify=True)
        self.expiry.assert_not_called()
        app.telegram_send.assert_not_called()

    def test_exit_ip_survives_gemini_and_lookup_failure(self):
        app._switch_role("backup_1")
        with patch.object(app, "query_exit_ip", return_value="192.0.2.7") as lookup:
            self.assertEqual(app.refresh_exit_ip(), 300)
            self.assertEqual(lookup.call_args.args[0], app.GATEWAY.upstream_port)
        app.monitor_check()
        app.run_gemini_test("backup_1")
        self.assertEqual(app.backup_profile(1)["exit_ip"], "192.0.2.7")
        with patch.object(app, "query_exit_ip", side_effect=TimeoutError):
            self.assertEqual(app.refresh_exit_ip(), 60)
        self.assertEqual(app.dashboard_state()["exit_ip"], "192.0.2.7")
        self.assertEqual(app.MONITOR_FAILURES, 0)
        app._switch_role("primary")
        self.assertNotEqual(app.dashboard_state()["exit_ip"], "192.0.2.7")

    def test_old_exit_ip_cannot_follow_a_switch(self):
        def switch(*args):
            app._switch_role("backup_1")
            return "192.0.2.8"
        with patch.object(app, "query_exit_ip", side_effect=switch):
            app.refresh_exit_ip()
        self.assertNotIn("exit_ip", app.LIVE_TESTS)
        self.assertNotEqual(app.backup_profile(1)["exit_ip"], "192.0.2.8")

    def test_saved_worker_refreshes_without_manual_test(self):
        app.stop_worker()
        app.load_saved_worker()
        with patch.object(app, "query_exit_ip", return_value="192.0.2.9"):
            app.refresh_exit_ip()
        self.assertEqual(app.dashboard_state()["exit_ip"], "192.0.2.9")
        self.assertEqual(app.configuration_health("primary")["exit_ip"], "192.0.2.9")
