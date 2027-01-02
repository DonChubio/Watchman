import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import threat_intel  # noqa: E402
import watchman  # noqa: E402


class ThreatIntelTestCase(unittest.TestCase):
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

    def test_private_ips_are_skipped_and_public_ips_extracted(self) -> None:
        self.assertFalse(threat_intel.is_public_ip("192.168.1.10"))
        self.assertFalse(threat_intel.is_public_ip("10.0.0.1"))
        self.assertFalse(threat_intel.is_public_ip("127.0.0.1"))
        self.assertTrue(threat_intel.is_public_ip("1.1.1.1"))

        events = [
            {"kind": "auth", "message": "5 failed logins from 192.168.1.5 and 8.8.8.8"},
            {"kind": "network", "message": "seen 8.8.8.8 and 10.20.30.40"},
        ]
        inds = threat_intel.extract_ips_from_events(events)
        self.assertEqual([i.value for i in inds], ["8.8.8.8"])

    def test_local_ioc_file_text_and_json_formats(self) -> None:
        txt = self.tmp / "iocs.txt"
        txt.write_text(
            "# comment\n"
            "1.2.3.4\n"
            "evil.example.org # note\n"
            + ("a" * 64)
            + "\n",
            encoding="utf-8",
        )
        iocs, err = threat_intel.load_local_ioc_file(txt)
        self.assertEqual(err, "")
        self.assertIn(("ip", "1.2.3.4"), iocs)
        self.assertIn(("domain", "evil.example.org"), iocs)
        self.assertIn(("sha256", "a" * 64), iocs)

        js = self.tmp / "iocs.json"
        js.write_text(json.dumps({"ips": ["9.9.9.9"], "domains": ["bad.example.com"]}), encoding="utf-8")
        jiocs, jerr = threat_intel.load_local_ioc_file(js)
        self.assertEqual(jerr, "")
        self.assertIn(("ip", "9.9.9.9"), jiocs)
        self.assertIn(("domain", "bad.example.com"), jiocs)

    def test_no_provider_configured_returns_unknown_exit_2(self) -> None:
        with mock.patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "", "VT_API_KEY": ""}, clear=False):
            report = threat_intel.run_threat_intel_audit(
                [threat_intel.Indicator(kind="ip", value="1.1.1.1", origin="cli")]
            )
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(threat_intel.threat_intel_exit_code(report), 2)

    def test_abuseipdb_and_virustotal_enrichment_with_caching(self) -> None:
        calls: list[str] = []

        def fake_get(url: str, headers: dict[str, str], timeout: int) -> dict[str, object]:
            calls.append(url)
            if "abuseipdb.com" in url:
                return {"data": {"abuseConfidenceScore": 85, "totalReports": 42}}
            if "virustotal.com/api/v3/ip_addresses/" in url:
                return {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 50, "undetected": 10}}}}
            return {}

        ind = [
            threat_intel.Indicator(kind="ip", value="1.2.3.4", origin="event:auth"),
            threat_intel.Indicator(kind="ip", value="192.168.1.99", origin="event:network"),
        ]
        report = threat_intel.run_threat_intel_audit(
            ind,
            abuseipdb_api_key="dummy-abuse",
            virustotal_api_key="dummy-vt",
            cache_lookup=watchman.load_threat_intel_cache,
            cache_store=watchman.save_threat_intel_cache,
            get_json=fake_get,
        )
        self.assertEqual(report["status"], "needs_attention")
        self.assertEqual(report["skipped_private_ips"], 1)
        self.assertEqual(report["summary"]["malicious"], 1)
        self.assertEqual(len(calls), 2)

        # Second run hits SQLite cache with zero HTTP calls
        report_cached = threat_intel.run_threat_intel_audit(
            [threat_intel.Indicator(kind="ip", value="1.2.3.4", origin="event:auth")],
            abuseipdb_api_key="dummy-abuse",
            virustotal_api_key="dummy-vt",
            cache_lookup=watchman.load_threat_intel_cache,
            cache_store=watchman.save_threat_intel_cache,
            get_json=fake_get,
        )
        self.assertEqual(report_cached["cache_hits"], 1)
        self.assertEqual(len(calls), 2)

    def test_cli_threat_intel_with_local_ioc_file_and_event_extraction(self) -> None:
        watchman.record_event("auth", "alert", "Brute force from 1.2.3.4", notify=False)
        ioc_file = self.tmp / "blocklist.txt"
        ioc_file.write_text("1.2.3.4\n", encoding="utf-8")

        out = io.StringIO()
        with (
            mock.patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "", "VT_API_KEY": ""}, clear=False),
            mock.patch.object(
                sys,
                "argv",
                ["watchman.py", "--threat-intel", "--ioc-file", str(ioc_file), "--json"],
            ),
            mock.patch.object(watchman, "send_notification") as notify_mock,
            contextlib.redirect_stdout(out),
        ):
            code = watchman.main()

        self.assertEqual(code, 1)
        data = json.loads(out.getvalue())
        self.assertEqual(data["summary"]["malicious"], 1)
        self.assertEqual(data["findings"][0]["value"], "1.2.3.4")
        notify_mock.assert_called_once()
        ti_alerts = [
            ev
            for ev in watchman.load_events(kind="threat_intel")
            if ev["level"] in ("alert", "warn")
        ]
        self.assertEqual(len(ti_alerts), 1)


if __name__ == "__main__":
    unittest.main()
