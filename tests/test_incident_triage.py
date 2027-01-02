import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import incident_triage  # noqa: E402
import watchman  # noqa: E402


class IncidentTriageTestCase(unittest.TestCase):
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

    def test_collect_bundle_redacts_alerts_and_handles_missing_commands(self) -> None:
        def fake_run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
            if cmd[0] == "ps":
                return subprocess.CompletedProcess(cmd, 0, stdout="1 0 root 0.1 0.2 init\n", stderr="")
            if cmd[0] == "ss":
                return subprocess.CompletedProcess(cmd, 0, stdout="LISTEN 0 128 0.0.0.0:22\n", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not found")

        alerts = [{"timestamp": "2027-01-02 16:00:00", "kind": "auth", "level": "alert", "message": "secret IP"}]
        with mock.patch.object(incident_triage.subprocess, "run", side_effect=fake_run):
            bundle = incident_triage.collect_triage_bundle(
                watchman_alerts=alerts,
                redact=True,
                platform_name="linux",
            )
        self.assertTrue(bundle["read_only"])
        self.assertTrue(bundle["redacted"])
        self.assertEqual(bundle["processes"]["status"], "ok")
        self.assertEqual(bundle["network_connections"]["status"], "ok")
        self.assertEqual(bundle["recent_logins"]["status"], "unavailable")
        self.assertEqual(bundle["watchman_alerts"][0]["message"], "[REDACTED]")

    def test_write_triage_bundle_json_and_md_with_sha256(self) -> None:
        bundle: incident_triage.TriageBundle = {
            "collected_at": "2027-01-02 16:05:00",
            "collected_at_utc": "2027-01-02T15:05:00Z",
            "read_only": True,
            "host": {"hostname": "mac", "platform": "macOS", "system": "Darwin", "release": "24", "machine": "arm64", "python": "3.12", "user": "alice"},
            "processes": {"source": "ps", "status": "ok", "entries": ["1 init"], "truncated": False, "note": ""},
            "network_connections": {"source": "lsof", "status": "ok", "entries": ["TCP *:22"], "truncated": False, "note": ""},
            "recent_logins": {"source": "last", "status": "ok", "entries": ["alice ttys000"], "truncated": False, "note": ""},
            "watchman_alerts": [{"timestamp": "2027-01-02 16:00:00", "kind": "files", "level": "alert", "message": "changed foo"}],
            "redacted": False,
        }
        md_path = self.tmp / "snap.md"
        saved_md, md_sha = incident_triage.write_triage_bundle(bundle, md_path, fmt="md")
        raw_md = saved_md.read_bytes()
        self.assertEqual(md_sha, hashlib.sha256(raw_md).hexdigest())
        self.assertIn("# Watchman Incident Triage Snapshot", raw_md.decode("utf-8"))

        json_path = self.tmp / "snap.json"
        saved_json, json_sha = incident_triage.write_triage_bundle(bundle, json_path, fmt="json")
        self.assertEqual(json_sha, hashlib.sha256(saved_json.read_bytes()).hexdigest())
        parsed = json.loads(saved_json.read_text(encoding="utf-8"))
        self.assertEqual(parsed["host"]["hostname"], "mac")

    def test_cli_triage_writes_file_logs_event_and_emits_json_summary(self) -> None:
        watchman.record_event("auth", "alert", "Suspicious login", notify=False)
        out_file = self.tmp / "triage.json"
        fake_proc = subprocess.CompletedProcess(["cmd"], 0, stdout="line1\n", stderr="")
        stdout = io.StringIO()
        with (
            mock.patch.object(incident_triage.subprocess, "run", return_value=fake_proc),
            mock.patch.object(
                sys,
                "argv",
                ["watchman.py", "--triage", "--triage-out", str(out_file), "--redact", "--json"],
            ),
            contextlib.redirect_stdout(stdout),
        ):
            code = watchman.main()

        self.assertEqual(code, 0)
        summary = json.loads(stdout.getvalue())
        self.assertEqual(summary["saved"], str(out_file.resolve()))
        self.assertTrue(summary["redacted"])
        self.assertEqual(len(summary["sha256"]), 64)
        self.assertTrue(out_file.exists())
        saved_bundle = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_bundle["watchman_alerts"][0]["message"], "[REDACTED]")
        self.assertEqual(len(watchman.load_events(kind="triage")), 1)


if __name__ == "__main__":
    unittest.main()
