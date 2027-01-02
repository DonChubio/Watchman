import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import permission_audit  # noqa: E402
import watchman  # noqa: E402


class PermissionAuditTestCase(unittest.TestCase):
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

    @unittest.skipIf(sys.platform == "win32", "POSIX mode bits only")
    def test_sensitive_home_files_flags_weak_ssh_perms(self) -> None:
        ssh_dir = self.tmp / ".ssh"
        ssh_dir.mkdir(mode=0o755)
        os.chmod(ssh_dir, 0o755)
        key = ssh_dir / "id_ed25519"
        key.write_text("dummy", encoding="utf-8")
        os.chmod(key, 0o644)

        findings = permission_audit.audit_sensitive_home_files(home_dir=self.tmp)
        ids = {f["id"] for f in findings}
        self.assertIn("sensitive:.ssh", ids)
        self.assertIn("sensitive:.ssh/id_ed25519", ids)

        os.chmod(ssh_dir, 0o700)
        os.chmod(key, 0o600)
        self.assertEqual(permission_audit.audit_sensitive_home_files(home_dir=self.tmp), [])

    @unittest.skipIf(sys.platform == "win32", "POSIX mode bits only")
    def test_directory_scan_detects_world_writable_and_ignores_sticky_dir(self) -> None:
        ww_file = self.tmp / "open.sh"
        ww_file.write_text("#!/bin/sh\n", encoding="utf-8")
        os.chmod(ww_file, 0o666)
        sticky_dir = self.tmp / "sticky"
        sticky_dir.mkdir()
        os.chmod(sticky_dir, 0o1777)

        findings, truncated = permission_audit.audit_directory_permissions([self.tmp])
        self.assertFalse(truncated)
        targets = {f["target"] for f in findings}
        self.assertIn(str(ww_file.resolve()), targets)
        self.assertNotIn(str(sticky_dir.resolve()), targets)

    @unittest.skipIf(sys.platform == "win32", "POSIX mode bits only")
    def test_path_hygiene_flags_empty_relative_and_writable_dir(self) -> None:
        ww_dir = self.tmp / "bin_open"
        ww_dir.mkdir()
        os.chmod(ww_dir, 0o777)
        path_val = f":relative/bin:{ww_dir}"

        findings = permission_audit.audit_path_hygiene(path_env=path_val)
        ids = {f["id"] for f in findings}
        self.assertIn("path:empty", ids)
        self.assertIn("path_rel:relative/bin", ids)
        self.assertIn(f"path_writable:{ww_dir}", ids)

    @unittest.skipIf(sys.platform == "win32", "POSIX mode bits only")
    def test_cron_script_detects_group_or_world_writable_target(self) -> None:
        script = self.tmp / "backup.sh"
        script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        os.chmod(script, 0o775)
        crontab_text = f"0 3 * * * {script} >/dev/null 2>&1\n"

        findings, note = permission_audit.audit_cron_scripts(crontab_output=crontab_text)
        self.assertEqual(note, "")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")

    def test_windows_scheduled_tasks_flags_temp_action(self) -> None:
        sample_csv = (
            'HostName,TaskName,Next Run Time,Status,Task To Run\n'
            'PC,\\MyTask,N/A,Ready,C:\\Users\\Alice\\Downloads\\helper.exe\n'
            'PC,\\SafeTask,N/A,Ready,C:\\Program Files\\App\\app.exe\n'
        )
        findings, note = permission_audit.audit_windows_scheduled_tasks(raw_csv=sample_csv)
        self.assertEqual(note, "")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["target"], "\\MyTask")

    def test_cli_perm_audit_json_and_persistence(self) -> None:
        scan_dir = self.tmp / "project"
        scan_dir.mkdir()
        fake_report: permission_audit.PermissionReport = {
            "checked_at": "2027-01-02 16:05:00",
            "platform": "macOS",
            "status": "needs_attention",
            "read_only": True,
            "scanned_dirs": [str(scan_dir)],
            "checks_run": ["sensitive_home_files"],
            "findings": [
                {
                    "id": "sensitive:.ssh/id_ed25519",
                    "category": "sensitive_files",
                    "severity": "critical",
                    "target": "/home/user/.ssh/id_ed25519",
                    "mode": "0644",
                    "detail_de": "SSH-Key zu offen (0644).",
                    "detail_en": "SSH key too open (0644).",
                    "recommendation_de": "chmod 0600",
                    "recommendation_en": "chmod 0600",
                }
            ],
            "summary": {"critical": 1, "high": 0, "medium": 0, "info": 0},
            "note": "",
        }
        out = io.StringIO()
        with (
            mock.patch.object(permission_audit, "run_permission_audit", return_value=fake_report),
            mock.patch.object(watchman, "send_notification") as notify_mock,
            mock.patch.object(sys, "argv", ["watchman.py", "--perm-audit", "-d", str(scan_dir), "--json"]),
            contextlib.redirect_stdout(out),
        ):
            code = watchman.main()
        self.assertEqual(code, 1)
        data = json.loads(out.getvalue())
        self.assertEqual(data["summary"]["critical"], 1)
        notify_mock.assert_called_once()
        self.assertEqual(len(watchman.load_events(kind="permissions")), 1)


if __name__ == "__main__":
    unittest.main()
