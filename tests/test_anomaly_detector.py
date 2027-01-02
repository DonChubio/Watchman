import contextlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import anomaly_detector  # noqa: E402
import watchman  # noqa: E402


class AnomalyDetectorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self._orig = (
            watchman.DB_FILE,
            watchman._LANG,
            watchman._NOTIFICATIONS_ENABLED,
        )
        watchman.DB_FILE = self.tmp / "watchman.db"
        watchman._INITIALIZED_DBS.clear()
        watchman._ACTIVE_EVENT_KEYS.clear()
        watchman.set_language("de")
        watchman.set_notifications_enabled(False)

    def tearDown(self) -> None:
        watchman.DB_FILE, lang, notify = self._orig
        watchman.set_language(lang)
        watchman.set_notifications_enabled(notify)
        watchman._INITIALIZED_DBS.clear()
        watchman._ACTIVE_EVENT_KEYS.clear()
        self._tmpdir.cleanup()

    def test_parse_syslog_and_iso_ssh_and_sudo_lines(self) -> None:
        lines = [
            "2027-01-02T14:00:01+01:00 web01 sshd[101]: Failed password for invalid user admin from 203.0.113.5 port 50001 ssh2",
            "2027-01-02T14:00:10+01:00 web01 sshd[102]: Invalid user oracle from 203.0.113.5 port 50002",
            "Jan  2 14:00:20 web01 sshd[103]: Accepted publickey for alice from 198.51.100.8 port 40000 ssh2",
            "Jan  2 14:00:30 web01 sudo[104]:   bob : 3 incorrect password attempts ; TTY=pts/0",
        ]
        events = anomaly_detector.parse_syslog_lines(lines, reference_year=2027)
        self.assertEqual(len(events), 4)
        self.assertEqual((events[0].outcome, events[0].user, events[0].source_ip), ("failed", "admin", "203.0.113.5"))
        self.assertEqual((events[1].outcome, events[1].user, events[1].source_ip), ("failed", "oracle", "203.0.113.5"))
        self.assertEqual((events[2].outcome, events[2].user, events[2].source_ip), ("success", "alice", "198.51.100.8"))
        self.assertEqual((events[3].outcome, events[3].user, events[3].source_ip), ("failed", "bob", "local"))

    def test_parse_macos_ndjson(self) -> None:
        raw = "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": "2027-01-02 14:10:01.123456+0100",
                        "processImagePath": "/usr/sbin/sshd",
                        "eventMessage": "Failed password for root from 203.0.113.9 port 2222 ssh2",
                    }
                ),
                "not-json-line",
                json.dumps(
                    {
                        "timestamp": "2027-01-02 14:10:05.000000+0100",
                        "processImagePath": "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
                        "eventMessage": "Authentication failed for user=chubio",
                    }
                ),
            ]
        )
        events = anomaly_detector.parse_macos_ndjson(raw)
        self.assertEqual(len(events), 2)
        self.assertEqual((events[0].service, events[0].source_ip, events[0].user), ("sshd", "203.0.113.9", "root"))
        self.assertEqual((events[1].service, events[1].user, events[1].outcome), ("loginwindow", "chubio", "failed"))

    def test_parse_windows_events_json_filters_logon_types(self) -> None:
        raw = json.dumps(
            [
                {
                    "Id": 4625,
                    "TimeCreated": "2027-01-02T14:20:00",
                    "Message": (
                        "An account failed to log on.\r\n"
                        "Account Name:\tSYSTEM\r\n"
                        "Account Name:\tAdministrator\r\n"
                        "Source Network Address:\t192.0.2.44\r\n"
                    ),
                },
                {
                    "Id": 4624,
                    "TimeCreated": "2027-01-02T14:20:10",
                    "Message": (
                        "An account was successfully logged on.\r\n"
                        "Logon Type:\t5\r\n"
                        "Account Name:\tSYSTEM\r\n"
                        "Account Name:\tSYSTEM\r\n"
                        "Source Network Address:\t-\r\n"
                    ),
                },
                {
                    "Id": 4624,
                    "TimeCreated": "2027-01-02T14:20:20",
                    "Message": (
                        "An account was successfully logged on.\r\n"
                        "Logon Type:\t10\r\n"
                        "Account Name:\tSYSTEM\r\n"
                        "Account Name:\tAdministrator\r\n"
                        "Source Network Address:\t192.0.2.44\r\n"
                    ),
                },
            ]
        )
        events = anomaly_detector.parse_windows_events_json(raw)
        self.assertEqual(len(events), 2)
        self.assertEqual((events[0].outcome, events[0].user, events[0].source_ip), ("failed", "Administrator", "192.0.2.44"))
        self.assertEqual((events[1].outcome, events[1].user, events[1].source_ip), ("success", "Administrator", "192.0.2.44"))

    def test_sliding_window_detects_brute_force_and_ignores_spread_events(self) -> None:
        base = datetime(2027, 1, 2, 14, 0, 0)
        spread = [
            anomaly_detector.AuthEvent(base + timedelta(minutes=i * 10), "failed", "sshd", "root", "203.0.113.1", "fail")
            for i in range(6)
        ]
        clean_report = anomaly_detector.analyze_auth_events(spread, window_seconds=300, failed_threshold=5)
        self.assertEqual(clean_report["status"], "ok")
        self.assertEqual(clean_report["findings"], [])

        burst = [
            anomaly_detector.AuthEvent(base + timedelta(seconds=i * 15), "failed", "sshd", "root", "203.0.113.2", "fail")
            for i in range(5)
        ]
        report = anomaly_detector.analyze_auth_events(burst, window_seconds=300, failed_threshold=5)
        self.assertEqual(report["status"], "needs_attention")
        kinds = {f["kind"] for f in report["findings"]}
        self.assertIn("brute_force_ip", kinds)
        self.assertIn("brute_force_user", kinds)
        self.assertEqual(anomaly_detector.auth_audit_exit_code(report), 1)

    def test_password_spray_detection(self) -> None:
        base = datetime(2027, 1, 2, 14, 0, 0)
        events = [
            anomaly_detector.AuthEvent(base + timedelta(seconds=10), "failed", "sshd", "alice", "203.0.113.7", "fail"),
            anomaly_detector.AuthEvent(base + timedelta(seconds=20), "failed", "sshd", "bob", "203.0.113.7", "fail"),
            anomaly_detector.AuthEvent(base + timedelta(seconds=30), "failed", "sshd", "carol", "203.0.113.7", "fail"),
        ]
        report = anomaly_detector.analyze_auth_events(events, window_seconds=300, failed_threshold=5)
        kinds = [f["kind"] for f in report["findings"]]
        self.assertEqual(kinds, ["password_spray"])

    def test_correlates_success_after_failures_with_file_changes(self) -> None:
        base = datetime(2027, 1, 2, 14, 0, 0)
        events = [
            anomaly_detector.AuthEvent(base + timedelta(seconds=10), "failed", "sshd", "deploy", "198.51.100.5", "fail"),
            anomaly_detector.AuthEvent(base + timedelta(seconds=20), "failed", "sshd", "deploy", "198.51.100.5", "fail"),
            anomaly_detector.AuthEvent(base + timedelta(seconds=30), "failed", "sshd", "deploy", "198.51.100.5", "fail"),
            anomaly_detector.AuthEvent(base + timedelta(seconds=45), "success", "sshd", "deploy", "198.51.100.5", "ok"),
        ]
        file_alerts = [
            {
                "timestamp": "2027-01-02 14:02:00",
                "kind": "files",
                "level": "alert",
                "message": "Geändert: /var/www/index.php",
            }
        ]
        report = anomaly_detector.analyze_auth_events(
            events,
            window_seconds=300,
            failed_threshold=5,
            recent_file_events=file_alerts,
            correlation_window_seconds=600,
        )
        self.assertEqual(report["summary"]["critical"], 1)
        critical = report["findings"][0]
        self.assertEqual(critical["kind"], "correlated_file_change")
        self.assertEqual(critical["correlated_files"], ["Geändert: /var/www/index.php"])

    def test_unsupported_platform_returns_exit_code_2_without_subprocess(self) -> None:
        with mock.patch.object(anomaly_detector.subprocess, "run") as run_mock:
            report = anomaly_detector.run_auth_audit(platform_name="freebsd14")
        run_mock.assert_not_called()
        self.assertEqual(report["status"], "unsupported")
        self.assertEqual(anomaly_detector.auth_audit_exit_code(report), 2)

    def test_cli_auth_audit_with_custom_log_and_sqlite_correlation(self) -> None:
        now = datetime.now()
        # Seed a recent Watchman file-change alert in SQLite
        watchman.record_event("files", "alert", "Geändert: authorized_keys", notify=False)
        log_file = self.tmp / "auth.log"
        lines = []
        for i in range(5):
            ts = (now - timedelta(seconds=90 - i * 10)).strftime("%Y-%m-%dT%H:%M:%S")
            lines.append(f"{ts} mac sshd[100]: Failed password for deploy from 203.0.113.55 port 22 ssh2")
        ts_ok = (now - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S")
        lines.append(f"{ts_ok} mac sshd[101]: Accepted password for deploy from 203.0.113.55 port 22 ssh2")
        log_file.write_text("\n".join(lines), encoding="utf-8")

        stdout = io.StringIO()
        with (
            mock.patch.object(
                sys,
                "argv",
                ["watchman.py", "--auth-audit", "--auth-log", str(log_file), "--json"],
            ),
            mock.patch.object(watchman, "send_notification") as notify_mock,
            contextlib.redirect_stdout(stdout),
        ):
            code = watchman.main()

        self.assertEqual(code, 1)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["status"], "needs_attention")
        self.assertEqual(data["summary"]["critical"], 1)
        self.assertEqual(data["events_parsed"], 6)
        notify_mock.assert_called_once()

        saved_events = watchman.load_events(kind="auth")
        self.assertTrue(len(saved_events) >= 1)

        # Re-running with same log must deduplicate active event_keys
        with (
            mock.patch.object(
                sys,
                "argv",
                ["watchman.py", "--auth-audit", "--auth-log", str(log_file), "--json"],
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code_again = watchman.main()
        self.assertEqual(code_again, 1)
        self.assertEqual(len(watchman.load_events(kind="auth")), len(saved_events))

    def test_linux_fallback_to_journalctl_when_auth_log_missing(self) -> None:
        sample = "2027-01-02T14:00:01+0000 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n"
        fake_proc = subprocess.CompletedProcess(args=["journalctl"], returncode=0, stdout=sample, stderr="")
        with (
            mock.patch.object(Path, "exists", return_value=False),
            mock.patch.object(anomaly_detector.subprocess, "run", return_value=fake_proc),
        ):
            events, source, status, _ = anomaly_detector.collect_auth_events(platform_name="linux")
        self.assertEqual(status, "ok")
        self.assertEqual(source, "journalctl")
        self.assertEqual(len(events), 1)

    def test_read_only_file_event_loader_handles_missing_db(self) -> None:
        self.assertEqual(watchman.load_recent_file_change_events(), [])


if __name__ == "__main__":
    unittest.main()
