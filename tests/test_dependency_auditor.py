import contextlib
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import dependency_auditor  # noqa: E402
import watchman  # noqa: E402


class DependencyAuditorTestCase(unittest.TestCase):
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

    def test_parse_requirements_txt_handles_pins_extras_markers_and_unpinned(self) -> None:
        content = """
        # Comment line
        -r base.txt
        Requests[security]==2.31.0 ; python_version >= "3.10"
        urllib3===1.26.15 # inline comment
        flask>=2.0.0
        pytest
        my_pkg==1.2.*
        """
        entries, unpinned = dependency_auditor._parse_requirements_txt(content, "requirements.txt")
        self.assertEqual([(e.name, e.version) for e in entries], [("requests", "2.31.0"), ("urllib3", "1.26.15")])
        self.assertEqual(unpinned, 3)

    def test_parse_pyproject_toml_pep621_and_poetry(self) -> None:
        content = """
[project]
name = "demo"
dependencies = [
    "requests==2.28.0",
    "pydantic>=2.0",
]

[tool.poetry.dependencies]
python = "^3.10"
jinja2 = "3.1.2"
httpx = "^0.25"
"""
        entries, unpinned = dependency_auditor._parse_pyproject_toml(content, "pyproject.toml")
        self.assertEqual([(e.name, e.version) for e in entries], [("requests", "2.28.0"), ("jinja2", "3.1.2")])
        self.assertEqual(unpinned, 2)

        # Explicitly verify Python 3.10 fallback path without tomllib
        with mock.patch.object(dependency_auditor, "tomllib", None):
            fb_entries, fb_unpinned = dependency_auditor._parse_pyproject_toml(content, "pyproject.toml")
        self.assertEqual([(e.name, e.version) for e in fb_entries], [("requests", "2.28.0"), ("jinja2", "3.1.2")])
        self.assertEqual(fb_unpinned, 2)

    def test_parse_toml_lockfiles_poetry_and_cargo(self) -> None:
        poetry_lock = """
[[package]]
name = "Django"
version = "4.2.1"

[[package]]
name = "certifi"
version = "2023.7.22"
"""
        entries, _ = dependency_auditor._parse_toml_lockfile(poetry_lock, "PyPI", "poetry.lock")
        self.assertEqual([(e.ecosystem, e.name, e.version) for e in entries], [("PyPI", "django", "4.2.1"), ("PyPI", "certifi", "2023.7.22")])

        with mock.patch.object(dependency_auditor, "tomllib", None):
            cargo_lock = '[[package]]\nname = "serde"\nversion = "1.0.190"\n'
            cargo_entries, _ = dependency_auditor._parse_toml_lockfile(cargo_lock, "crates.io", "Cargo.lock")
        self.assertEqual([(e.ecosystem, e.name, e.version) for e in cargo_entries], [("crates.io", "serde", "1.0.190")])

    def test_parse_package_lock_v2_and_v1(self) -> None:
        v2 = json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/a/node_modules/@scope/pkg": {"version": "2.0.1"},
                },
            }
        )
        entries_v2, _ = dependency_auditor._parse_package_lock_json(v2, "package-lock.json")
        self.assertEqual([(e.name, e.version) for e in entries_v2], [("lodash", "4.17.20"), ("@scope/pkg", "2.0.1")])

        v1 = json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "express": {"version": "4.17.1", "dependencies": {"qs": {"version": "6.5.2"}}},
                },
            }
        )
        entries_v1, _ = dependency_auditor._parse_package_lock_json(v1, "package-lock.json")
        self.assertEqual([(e.name, e.version) for e in entries_v1], [("express", "4.17.1"), ("qs", "6.5.2")])

    def test_discover_manifests_skips_ignored_dirs(self) -> None:
        (self.tmp / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")
        sub = self.tmp / "sub"
        sub.mkdir()
        (sub / "package.json").write_text('{"dependencies": {"lodash": "4.17.20"}}', encoding="utf-8")
        ignored = self.tmp / "node_modules" / "nested"
        ignored.mkdir(parents=True)
        (ignored / "package.json").write_text('{"dependencies": {"fake": "1.0.0"}}', encoding="utf-8")

        found = dependency_auditor.discover_manifests([self.tmp])
        self.assertEqual({p.name for p in found}, {"requirements.txt", "package.json"})
        self.assertEqual(len(found), 2)

    def test_query_osv_batch_parses_vulns_severity_and_fix_version(self) -> None:
        deps = [
            dependency_auditor.DependencyEntry("PyPI", "requests", "2.28.0", "requirements.txt"),
            dependency_auditor.DependencyEntry("PyPI", "requests", "2.28.0", "sub/requirements.txt"),
            dependency_auditor.DependencyEntry("npm", "lodash", "4.17.20", "package-lock.json"),
        ]

        def fake_post(url: str, payload: dict[str, object], timeout: int) -> dict[str, object]:
            self.assertEqual(url, dependency_auditor.OSV_QUERYBATCH_URL)
            # Deduplicated to 2 queries (npm/lodash + PyPI/requests)
            self.assertEqual(len(payload["queries"]), 2)
            return {
                "results": [
                    {"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}]},
                    {"vulns": []},
                ]
            }

        def fake_get(url: str, timeout: int) -> dict[str, object]:
            return {
                "id": "GHSA-xxxx-yyyy-zzzz",
                "summary": "Header leak on redirect",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "requests"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}],
                    }
                ],
            }

        findings, status, note = dependency_auditor.query_osv_batch(
            deps, post_json=fake_post, get_json=fake_get
        )
        self.assertEqual(status, "needs_attention")
        self.assertEqual(note, "")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["fixed_version"], "2.31.0")
        self.assertEqual(f["manifests"], ["requirements.txt", "sub/requirements.txt"])

    def test_query_osv_batch_handles_network_error(self) -> None:
        deps = [dependency_auditor.DependencyEntry("PyPI", "requests", "2.28.0", "requirements.txt")]

        def failing_post(url: str, payload: dict[str, object], timeout: int) -> dict[str, object]:
            raise urllib.error.URLError("offline")

        findings, status, note = dependency_auditor.query_osv_batch(deps, post_json=failing_post)
        self.assertEqual(findings, [])
        self.assertEqual(status, "unknown")
        self.assertIn("unreachable", note)

    def test_cli_dep_audit_offline_and_online_deduplication(self) -> None:
        (self.tmp / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")

        out_offline = io.StringIO()
        with (
            mock.patch.object(
                sys,
                "argv",
                ["watchman.py", "--dep-audit", "--dep-offline", "-d", str(self.tmp), "--json"],
            ),
            contextlib.redirect_stdout(out_offline),
        ):
            code = watchman.main()
        self.assertEqual(code, 0)
        off_data = json.loads(out_offline.getvalue())
        self.assertTrue(off_data["offline"])
        self.assertEqual(off_data["dependencies_checked"], 1)

        fake_report: dependency_auditor.DependencyReport = {
            "checked_at": "2027-01-02 15:45:00",
            "source": "OSV.dev",
            "status": "needs_attention",
            "read_only": True,
            "offline": False,
            "manifests_scanned": [str(self.tmp / "requirements.txt")],
            "dependencies_checked": 1,
            "unpinned_count": 0,
            "findings": [
                {
                    "id": "PyPI:requests@2.28.0:GHSA-1234",
                    "vuln_id": "GHSA-1234",
                    "ecosystem": "PyPI",
                    "package": "requests",
                    "version": "2.28.0",
                    "severity": "high",
                    "fixed_version": "2.31.0",
                    "summary": "Example issue",
                    "manifests": [str(self.tmp / "requirements.txt")],
                    "detail_de": "GHSA-1234 in requests==2.28.0 (PyPI) · Fix: 2.31.0",
                    "detail_en": "GHSA-1234 in requests==2.28.0 (PyPI) · Fix: 2.31.0",
                }
            ],
            "summary": {"critical": 0, "high": 1, "medium": 0, "info": 0},
            "note": "",
        }
        out_online = io.StringIO()
        with (
            mock.patch.object(dependency_auditor, "run_dependency_audit", return_value=fake_report),
            mock.patch.object(watchman, "send_notification") as notify_mock,
            mock.patch.object(sys, "argv", ["watchman.py", "--dep-audit", "-d", str(self.tmp), "--json"]),
            contextlib.redirect_stdout(out_online),
        ):
            code_online = watchman.main()
        self.assertEqual(code_online, 1)
        notify_mock.assert_called_once()
        dep_alerts = watchman.load_events(kind="dependencies", alerts_only=True)
        self.assertEqual(len(dep_alerts), 1)
        dep_all = watchman.load_events(kind="dependencies")
        self.assertEqual(len(dep_all), 2)

        # Running again with identical finding must deduplicate active event_key
        with (
            mock.patch.object(dependency_auditor, "run_dependency_audit", return_value=fake_report),
            mock.patch.object(sys, "argv", ["watchman.py", "--dep-audit", "-d", str(self.tmp), "--json"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code_again = watchman.main()
        self.assertEqual(code_again, 1)
        self.assertEqual(len(watchman.load_events(kind="dependencies", alerts_only=True)), 1)
        self.assertEqual(len(watchman.load_events(kind="dependencies")), 2)


if __name__ == "__main__":
    unittest.main()
