import contextlib
import csv
import ipaddress
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import watchman  # noqa: E402

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class WatchmanTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self._orig = (
            watchman.DB_FILE,
            watchman.DEVICES_FILE,
            watchman.BASELINE_FILE,
            watchman.EVENTS_FILE,
            watchman.read_arp_table,
            watchman._LANG,
            watchman._NOTIFICATIONS_ENABLED,
        )
        watchman.DB_FILE = self.tmp / "watchman.db"
        watchman.DEVICES_FILE = self.tmp / "known_devices.json"
        watchman.BASELINE_FILE = self.tmp / "file_baseline.json"
        watchman.EVENTS_FILE = self.tmp / "watchman_events.jsonl"
        watchman._INITIALIZED_DBS.clear()
        watchman._ACTIVE_EVENT_KEYS.clear()
        watchman.set_language("de")
        watchman.set_notifications_enabled(False)

    def tearDown(self) -> None:
        (
            watchman.DB_FILE,
            watchman.DEVICES_FILE,
            watchman.BASELINE_FILE,
            watchman.EVENTS_FILE,
            watchman.read_arp_table,
            lang,
            notify,
        ) = self._orig
        watchman.set_language(lang)
        watchman.set_notifications_enabled(notify)
        watchman._INITIALIZED_DBS.clear()
        watchman._ACTIVE_EVENT_KEYS.clear()
        self._tmpdir.cleanup()

    def test_parse_arp_output_filters_broadcast_and_incomplete(self) -> None:
        sample = "\n".join(
            [
                "router.local (192.168.1.1) at aa:b:cc:dd:ee:01 on en0 ifscope [ethernet]",
                "? (192.168.1.25) at (incomplete) on en0 ifscope [ethernet]",
                "? (224.0.0.251) at 01:00:5e:00:00:fb on en0 ifscope permanent",
                "? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]",
            ]
        )
        parsed = watchman.parse_arp_output(sample)
        self.assertEqual(
            parsed,
            {"aa:0b:cc:dd:ee:01": {"ip": "192.168.1.1", "hostname": "router.local"}},
        )
        self.assertEqual(
            watchman.parse_arp_output("192.168.1.1 aa-bb-cc-dd-ee-01 dynamic"),
            {"aa:bb:cc:dd:ee:01": {"ip": "192.168.1.1", "hostname": ""}},
        )

    def test_read_arp_table_distinguishes_empty_success_from_command_failure(self) -> None:
        with (
            contextlib.redirect_stdout(io.StringIO()) as output,
            mock.patch.object(
                watchman.subprocess,
                "run",
                return_value=mock.Mock(returncode=0, stdout="", stderr=""),
            ),
        ):
            devices, status = watchman.read_arp_table()
        self.assertEqual(devices, {})
        self.assertEqual(status, "success")
        self.assertNotIn("fehlgeschlagen", output.getvalue())

        with (
            contextlib.redirect_stdout(io.StringIO()) as output,
            mock.patch.object(
                watchman.subprocess,
                "run",
                return_value=mock.Mock(returncode=1, stdout="", stderr="permission denied"),
            ),
        ):
            devices, status = watchman.read_arp_table()
        self.assertEqual(devices, {})
        self.assertEqual(status, "failed")
        self.assertIn("permission denied", output.getvalue())

        with (
            contextlib.redirect_stdout(io.StringIO()) as output,
            mock.patch.object(
                watchman.subprocess,
                "run",
                return_value=mock.Mock(returncode=0, stdout="unexpected arp output", stderr=""),
            ),
        ):
            devices, status = watchman.read_arp_table()
        self.assertEqual(devices, {})
        self.assertEqual(status, "unsupported")
        self.assertIn("nicht erkannt", output.getvalue())

        with mock.patch.object(
            watchman.subprocess,
            "run",
            return_value=mock.Mock(
                returncode=0,
                stdout="Interface: 192.168.1.2\nInternet Address      Physical Address      Type\n",
                stderr="",
            ),
        ):
            devices, status = watchman.read_arp_table()
        self.assertEqual(devices, {})
        self.assertEqual(status, "success")

        with mock.patch.object(
            watchman.subprocess,
            "run",
            return_value=mock.Mock(
                returncode=0,
                stdout="? (192.168.1.25) at (incomplete) on en0\n",
                stderr="",
            ),
        ):
            devices, status = watchman.read_arp_table()
        self.assertEqual(devices, {})
        self.assertEqual(status, "success")

    def test_detect_default_route_subnet_on_linux(self) -> None:
        results = [
            mock.Mock(stdout="192.0.2.1 via 10.0.0.1 dev eth0 src 10.0.0.4 uid 1000\n"),
            mock.Mock(stdout="2: eth0 inet 10.0.0.4/20 brd 10.0.15.255 scope global eth0\n"),
        ]
        with (
            mock.patch.object(watchman.sys, "platform", "linux"),
            mock.patch.object(watchman.subprocess, "run", side_effect=results),
        ):
            interface = watchman.detect_local_interface()
        self.assertEqual(interface, ipaddress.IPv4Interface("10.0.0.4/20"))

    def test_detect_default_route_subnet_on_macos(self) -> None:
        results = [
            mock.Mock(stdout="   gateway: 192.168.1.1\n interface: en0\n"),
            mock.Mock(stdout="en0: flags=8863<UP>\n\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255\n"),
        ]
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman.subprocess, "run", side_effect=results),
        ):
            interface = watchman.detect_local_interface()
        self.assertEqual(interface, ipaddress.IPv4Interface("192.168.1.23/24"))

    def test_detect_default_route_subnet_on_windows(self) -> None:
        with (
            mock.patch.object(watchman.sys, "platform", "win32"),
            mock.patch.object(watchman.subprocess, "run", return_value=mock.Mock(stdout="10.30.0.15/22\n")),
        ):
            interface = watchman.detect_local_interface()
        self.assertEqual(interface, ipaddress.IPv4Interface("10.30.0.15/22"))

    def test_detect_named_interface_on_linux(self) -> None:
        result = mock.Mock(stdout="2: wlan0 inet 192.168.5.12/24 brd 192.168.5.255 scope global\n")
        with (
            mock.patch.object(watchman.sys, "platform", "linux"),
            mock.patch.object(watchman.subprocess, "run", return_value=result) as run,
        ):
            interface = watchman.detect_named_interface("wlan0")
        self.assertEqual(interface, ipaddress.IPv4Interface("192.168.5.12/24"))
        self.assertEqual(run.call_args.args[0][-2:], ["dev", "wlan0"])

    def test_detect_named_interface_on_macos(self) -> None:
        result = mock.Mock(
            stdout="en0: flags=8863<UP>\n\tinet 192.168.5.12 netmask 0xffffff00 broadcast 192.168.5.255\n"
        )
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman.subprocess, "run", return_value=result) as run,
        ):
            interface = watchman.detect_named_interface("en0")
        self.assertEqual(interface, ipaddress.IPv4Interface("192.168.5.12/24"))
        self.assertEqual(run.call_args.args[0], ["ifconfig", "en0"])

    def test_detect_named_interface_on_windows(self) -> None:
        result = mock.Mock(
            stdout='[{"InterfaceAlias":"Wi-Fi","IPAddress":"192.168.5.12","PrefixLength":24},'
            '{"InterfaceAlias":"Ethernet","IPAddress":"10.0.0.4","PrefixLength":8}]'
        )
        with (
            mock.patch.object(watchman.sys, "platform", "win32"),
            mock.patch.object(watchman.subprocess, "run", return_value=result),
        ):
            interface = watchman.detect_named_interface("wi-fi")
        self.assertEqual(interface, ipaddress.IPv4Interface("192.168.5.12/24"))

    def test_parse_subnet_override_requires_usable_ipv4_cidr(self) -> None:
        self.assertEqual(
            watchman._parse_ipv4_interface("192.168.5.0/24"),
            ipaddress.IPv4Interface("192.168.5.0/24"),
        )
        self.assertIsNone(watchman._parse_ipv4_interface("2001:db8::1/64"))
        self.assertIsNone(watchman._parse_ipv4_interface("not-a-subnet"))

    def test_normalize_network_target(self) -> None:
        self.assertEqual(watchman.normalize_network_target("auto", "ignored"), ("auto", ""))
        self.assertEqual(
            watchman.normalize_network_target("subnet", "192.168.5.0/24"),
            ("subnet", "192.168.5.0/24"),
        )
        self.assertEqual(watchman.normalize_network_target("subnet", "invalid"), ("auto", ""))
        self.assertEqual(watchman.normalize_network_target("other", "value"), ("auto", ""))

    def test_unavailable_saved_interface_falls_back_to_default_route(self) -> None:
        fallback = ipaddress.IPv4Interface("10.0.0.4/24")
        with (
            mock.patch.object(watchman, "detect_named_interface", return_value=None),
            mock.patch.object(watchman, "detect_local_interface", return_value=fallback),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            interface, target = watchman.resolve_network_target("interface", "wlan0")
        self.assertEqual((interface, target), (fallback, "auto"))
        self.assertIn("wlan0", output.getvalue())
        self.assertIn("automatische Erkennung", output.getvalue())

    def test_prompt_network_target_sets_and_enables_manual_subnet(self) -> None:
        state = {"ping_subnet": False, "network_target_mode": "auto", "network_target_value": ""}
        with (
            mock.patch("builtins.input", side_effect=["3", "192.168.5.0/24"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            watchman.prompt_network_target(state)
        self.assertEqual(state["network_target_mode"], "subnet")
        self.assertEqual(state["network_target_value"], "192.168.5.0/24")
        self.assertTrue(state["ping_subnet"])

    def test_network_check_uses_detected_subnet_for_opt_in_sweep(self) -> None:
        interface = ipaddress.IPv4Interface("192.168.10.4/23")
        with contextlib.redirect_stdout(io.StringIO()):
            with (
                mock.patch.object(watchman, "detect_local_interface", return_value=interface),
                mock.patch.object(watchman, "ping_local_subnet") as ping_sweep,
                mock.patch.object(watchman, "read_arp_table", return_value=({}, "success")),
            ):
                watchman.run_network_check(ping_subnet=True)
        ping_sweep.assert_called_once_with(interface)

    def test_network_check_uses_explicit_interface_for_sweep(self) -> None:
        interface = ipaddress.IPv4Interface("192.168.10.4/23")
        with contextlib.redirect_stdout(io.StringIO()):
            with (
                mock.patch.object(watchman, "detect_local_interface") as detect,
                mock.patch.object(watchman, "ping_local_subnet") as ping_sweep,
                mock.patch.object(watchman, "read_arp_table", return_value=({}, "success")),
            ):
                watchman.run_network_check(ping_subnet=True, network_interface=interface)
        detect.assert_not_called()
        ping_sweep.assert_called_once_with(interface)

    def test_network_scan_summary_records_target_status_and_counts(self) -> None:
        interface = ipaddress.IPv4Interface("192.168.10.4/23")
        with contextlib.redirect_stdout(io.StringIO()):
            with (
                mock.patch.object(watchman, "resolve_network_target", return_value=(interface, "subnet")),
                mock.patch.object(watchman, "ping_local_subnet", return_value=False),
                mock.patch.object(watchman, "read_arp_table", return_value=({}, "success")),
            ):
                watchman.run_network_check(
                    ping_subnet=True,
                    network_target_mode="subnet",
                    network_target_value="192.168.10.0/23",
                )
        scans = watchman.load_network_scan_events()
        self.assertEqual(len(scans), 1)
        self.assertIn("192.168.10.0/23", scans[0]["message"])
        self.assertIn("übersprungen", scans[0]["message"])
        self.assertIn("ARP erfolgreich", scans[0]["message"])
        self.assertIn("Geräte 0", scans[0]["message"])
        self.assertIn("neu 0", scans[0]["message"])
        self.assertEqual(watchman.load_history_events(kind="network"), scans)

    def test_network_check_records_arp_failure_without_reporting_empty_table(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with mock.patch.object(watchman, "read_arp_table", return_value=({}, "failed")):
                result = watchman.run_network_check(ping_subnet=False)
        self.assertNotIn("Keine Geräte in der ARP-Tabelle gefunden.", output.getvalue())
        self.assertEqual(result.arp_status, "failed")
        self.assertTrue(result.failed)
        scans = watchman.load_network_scan_events()
        self.assertEqual(len(scans), 1)
        self.assertIn("ARP fehlgeschlagen", scans[0]["message"])

    def test_network_scan_history_retention_and_clear(self) -> None:
        with mock.patch.object(watchman, "MAX_NETWORK_SCANS", 2):
            for idx in range(3):
                watchman.record_network_scan(
                    f"192.168.{idx}.0/24",
                    "subnet",
                    "completed",
                    "success",
                    active_devices=idx + 1,
                    new_devices=idx,
                )
        scans = watchman.load_network_scan_events()
        self.assertEqual(len(scans), 2)
        self.assertNotIn("192.168.0.0/24", scans[0]["message"])
        self.assertIn("192.168.1.0/24", scans[0]["message"])
        self.assertEqual(watchman.count_history_entries(), 2)
        watchman.clear_events_file()
        self.assertEqual(watchman.count_history_entries(), 0)

    def test_network_scan_history_migrates_legacy_table_with_unknown_arp_status(self) -> None:
        with sqlite3.connect(watchman.DB_FILE) as conn:
            conn.execute(
                """
                CREATE TABLE network_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    target TEXT NOT NULL,
                    selection TEXT NOT NULL,
                    sweep_status TEXT NOT NULL,
                    active_devices INTEGER NOT NULL,
                    new_devices INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO network_scans "
                "(timestamp, target, selection, sweep_status, active_devices, new_devices) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("2027-01-01 10:00:00", "192.168.1.0/24", "subnet", "completed", 2, 0),
            )
        scans = watchman.load_network_scan_events()
        self.assertEqual(len(scans), 1)
        self.assertIn("ARP unbekannt", scans[0]["message"])

    def test_subnet_cli_runs_only_network_check_with_selected_cidr(self) -> None:
        interface = ipaddress.IPv4Interface("192.168.5.0/24")
        with (
            mock.patch.object(watchman.sys, "argv", ["watchman.py", "--subnet", "192.168.5.0/24"]),
            mock.patch.object(
                watchman,
                "load_settings",
                return_value={"network_target_mode": "interface", "network_target_value": "eth0"},
            ),
            mock.patch.object(
                watchman,
                "run_network_check",
                return_value=watchman.NetworkCheckResult(0, 0, "success", "disabled"),
            ) as network_check,
            mock.patch.object(watchman, "run_file_checks") as file_check,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = watchman.main()
        self.assertEqual(result, 0)
        network_check.assert_called_once_with(
            ping_subnet=True,
            reset=False,
            network_target_mode="subnet",
            network_target_value=str(interface),
        )
        file_check.assert_not_called()

    def test_network_cli_uses_saved_target_without_override(self) -> None:
        with (
            mock.patch.object(watchman.sys, "argv", ["watchman.py", "--network", "--ping-subnet"]),
            mock.patch.object(
                watchman,
                "load_settings",
                return_value={
                    "ping_subnet": True,
                    "network_target_mode": "subnet",
                    "network_target_value": "10.8.0.0/24",
                },
            ),
            mock.patch.object(
                watchman,
                "run_network_check",
                return_value=watchman.NetworkCheckResult(0, 0, "success", "disabled"),
            ) as network_check,
            mock.patch.object(watchman, "run_file_checks") as file_check,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = watchman.main()
        self.assertEqual(result, 0)
        network_check.assert_called_once_with(
            ping_subnet=True,
            reset=False,
            network_target_mode="subnet",
            network_target_value="10.8.0.0/24",
        )
        file_check.assert_not_called()

    def test_network_cli_json_reports_status_and_returns_nonzero_on_failure(self) -> None:
        with (
            mock.patch.object(watchman.sys, "argv", ["watchman.py", "--network", "--json"]),
            mock.patch.object(watchman, "load_settings", return_value={}),
            mock.patch.object(
                watchman,
                "run_network_check",
                return_value=watchman.NetworkCheckResult(0, 0, "failed", "disabled"),
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            result = watchman.main()
        payload = json.loads(output.getvalue())
        self.assertEqual(result, 1)
        self.assertEqual(
            payload["network"],
            {
                "active_devices": 0,
                "new_devices": 0,
                "arp_status": "failed",
                "sweep_status": "disabled",
            },
        )

    def test_ping_sweep_skips_subnets_above_target_limit(self) -> None:
        interface = ipaddress.IPv4Interface("10.0.0.1/8")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with mock.patch.object(watchman, "ping_host") as ping:
                completed = watchman.ping_local_subnet(interface)
        ping.assert_not_called()
        self.assertFalse(completed)
        self.assertIn("übersprungen", output.getvalue())

    def test_sqlite_wal_and_legacy_migration(self) -> None:
        leg_dir = self.tmp / "legacy"
        leg_dir.mkdir()
        leg_file = leg_dir / "old.txt"
        leg_file.write_text("legacy")
        leg_hash = watchman.sha256_file(leg_file)

        watchman.DEVICES_FILE.write_text(
            json.dumps({"aa:bb:cc:dd:ee:01": {"ip": "192.168.1.1", "hostname": "router", "alias": "Main"}})
        )
        watchman.BASELINE_FILE.write_text(
            json.dumps({str(leg_dir.resolve()): {"old.txt": leg_hash}})
        )
        watchman.EVENTS_FILE.write_text(
            json.dumps({"timestamp": "2027-01-01 10:00:00", "kind": "network", "level": "info", "message": "Boot"}) + "\n"
        )

        self.assertEqual(watchman.load_devices()["aa:bb:cc:dd:ee:01"]["alias"], "Main")
        self.assertEqual(watchman.load_folder_baseline(str(leg_dir.resolve()))["old.txt"]["sha256"], leg_hash)
        self.assertEqual(watchman.count_events(), 1)
        with watchman._db_session() as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")

    def test_database_sessions_close_and_errors_propagate(self) -> None:
        with watchman._db_session() as conn:
            conn.execute("SELECT 1")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

        with mock.patch.object(watchman, "_open_db", side_effect=sqlite3.OperationalError("database unavailable")):
            with self.assertRaises(sqlite3.OperationalError):
                watchman.load_settings()
            with self.assertRaises(sqlite3.OperationalError):
                watchman.record_event("files", "info", "test", event_key="failed-write")
        self.assertNotIn("failed-write", watchman._ACTIVE_EVENT_KEYS)

    def test_empty_folder_cache_ignore_and_persistent_alerts(self) -> None:
        d1 = self.tmp / "alpha"
        d2 = self.tmp / "beta"
        d1.mkdir()
        d2.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(d1), (0, 0, False))
        self.assertEqual(watchman.load_folder_baseline(str(d1.resolve())), {})

        keep = d1 / "keep.txt"
        keep.write_text("v1")
        (d1 / "skip.log").write_text("noise")
        (d2 / "other.txt").write_text("ok")

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(d1, ignore_patterns=["*.log"]), (1, 1, False))
            self.assertEqual(watchman.run_file_check(d1, ignore_patterns=["*.log"]), (1, 1, False))
            self.assertEqual(watchman.run_file_check(d2), (1, 0, False))
            self.assertEqual(watchman.run_file_check(d1, reset=True, ignore_patterns=["*.log"]), (1, 0, False))

        # Other folder stays intact after resetting d1
        self.assertIn("other.txt", watchman.load_folder_baseline(str(d2.resolve())))

        # Metadata cache hit
        prev = watchman.load_folder_baseline(str(d1.resolve()))
        _, _, stats = watchman.scan_folder(d1, previous=prev, ignore_patterns=["*.log"])
        self.assertEqual(stats["cached"], 1)
        self.assertEqual(stats["hashed"], 0)
        self.assertEqual(stats["ignored"], 1)

        # Touch same content -> re-hashes, no false alarm
        future = time.time() + 10
        os.utime(keep, (future, future))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(d1, ignore_patterns=["*.log"]), (1, 0, False))

    def test_file_limit_only_truncates_when_more_files_exist(self) -> None:
        folder = self.tmp / "limited"
        folder.mkdir()
        (folder / "a.txt").write_text("first")

        entries, truncated, _ = watchman.scan_folder(folder, max_files=1)
        self.assertEqual(set(entries), {"a.txt"})
        self.assertFalse(truncated)

        (folder / "b.txt").write_text("second")
        entries, truncated, _ = watchman.scan_folder(folder, max_files=1)
        self.assertEqual(set(entries), {"a.txt"})
        self.assertTrue(truncated)

    def test_incomplete_file_scan_preserves_baseline(self) -> None:
        folder = self.tmp / "incomplete"
        folder.mkdir()
        (folder / "a.txt").write_text("first")
        (folder / "b.txt").write_text("second")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(folder, max_files=10), (2, 0, False))

        folder_key = str(folder.resolve())
        baseline_before = watchman.load_folder_baseline(folder_key)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(watchman.run_file_check(folder, max_files=1), (1, 0, True))
        self.assertEqual(watchman.load_folder_baseline(folder_key), baseline_before)
        self.assertIn("unvollständig", output.getvalue())

        fresh = self.tmp / "fresh"
        fresh.mkdir()
        (fresh / "a.txt").write_text("first")
        (fresh / "b.txt").write_text("second")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(fresh, max_files=1), (1, 0, True))
        self.assertIsNone(watchman.load_folder_baseline(str(fresh.resolve())))

    def test_network_alerts_persist_and_aliases_survive_reset(self) -> None:
        watchman.read_arp_table = lambda: (
            {"aa:bb:cc:dd:ee:01": {"ip": "192.168.1.1", "hostname": "fritz.box"}},
            "success",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                watchman.run_network_check(False),
                watchman.NetworkCheckResult(1, 0, "success", "disabled"),
            )
        watchman.upsert_device("aa:bb:cc:dd:ee:01", "192.168.1.1", "fritz.box", "Router")

        watchman.read_arp_table = lambda: (
            {
                "aa:bb:cc:dd:ee:01": {"ip": "192.168.1.1", "hostname": "fritz.box"},
                "aa:bb:cc:dd:ee:02": {"ip": "192.168.1.42", "hostname": "guest"},
            },
            "success",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            expected = watchman.NetworkCheckResult(2, 1, "success", "disabled")
            self.assertEqual(watchman.run_network_check(False), expected)
            self.assertEqual(watchman.run_network_check(False), expected)
        alerts = watchman.load_events(kind="network", alerts_only=True)
        self.assertEqual(len(alerts), 1)

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                watchman.run_network_check(False, reset=True),
                watchman.NetworkCheckResult(2, 0, "success", "disabled"),
            )
        self.assertEqual(watchman.load_devices()["aa:bb:cc:dd:ee:01"]["alias"], "Router")

    def test_settings_persistence_and_event_search(self) -> None:
        watchman.set_language("en")
        state = {
            "watch_dirs": [self.tmp],
            "ping_subnet": True,
            "network_target_mode": "subnet",
            "network_target_value": "192.168.10.0/24",
            "interval": 45,
            "ignore_patterns": ["*.log", "*.tmp"],
            "max_files": 250,
            "notifications": True,
        }
        watchman.save_settings(state)
        loaded = watchman.load_settings()
        self.assertEqual(loaded["lang"], "en")
        self.assertEqual(loaded["watch_dirs"], [str(self.tmp)])
        self.assertTrue(loaded["ping_subnet"])
        self.assertEqual(loaded["network_target_mode"], "subnet")
        self.assertEqual(loaded["network_target_value"], "192.168.10.0/24")
        self.assertEqual(loaded["interval"], 45)
        self.assertEqual(loaded["ignore_patterns"], ["*.log", "*.tmp"])
        self.assertEqual(loaded["max_files"], 250)
        self.assertTrue(loaded["notifications"])

        watchman.record_event("network", "alert", "New device: RouterGuest")
        watchman.record_event("files", "warn", "File modified: notes.md")
        self.assertEqual(len(watchman.load_events(search="routerguest")), 1)
        self.assertEqual(len(watchman.load_events(kind="files", search="notes")), 1)
        self.assertEqual(len(watchman.load_events(search="nonexistent")), 0)

    def test_notifications_only_fire_on_new_alerts(self) -> None:
        watchman.set_notifications_enabled(True)
        with mock.patch.object(watchman, "send_notification", return_value=True) as mocked:
            watchman.record_event("network", "info", "All good")
            watchman.record_event("network", "alert", "Unknown MAC", event_key="k1")
            watchman.record_event("network", "alert", "Unknown MAC", event_key="k1")
            self.assertEqual(mocked.call_count, 1)

    def test_exports_md_json_csv(self) -> None:
        events = [{"timestamp": "2027-01-01 20:00:00", "kind": "network", "level": "alert", "message": "New device"}]
        watchman.set_language("en")
        p_md = watchman.export_events(events, "md", self.tmp / "out.md")
        p_js = watchman.export_events(events, "json", self.tmp / "out.json")
        p_csv = watchman.export_events(events, "csv", self.tmp / "out.csv")
        self.assertIn("# Watchman Event Report", p_md.read_text(encoding="utf-8"))
        self.assertEqual(len(json.loads(p_js.read_text(encoding="utf-8"))), 1)
        with p_csv.open(encoding="utf-8") as fh:
            rows = list(csv.reader(fh))
        self.assertEqual(rows[0], ["timestamp", "kind", "level", "message"])
        self.assertEqual(len(rows), 2)

    def test_export_redaction_hides_messages_in_all_formats(self) -> None:
        events = [
            {
                "timestamp": "2027-01-01 20:00:00",
                "kind": "network",
                "level": "alert",
                "message": "New device 192.168.1.42 aa:bb:cc:dd:ee:ff router.home",
            }
        ]
        original_message = events[0]["message"]
        for fmt in ("md", "json", "csv"):
            path = watchman.export_events(events, fmt, self.tmp / f"redacted.{fmt}", redact=True)
            content = path.read_text(encoding="utf-8")
            self.assertIn("[REDACTED]", content)
            self.assertNotIn("192.168.1.42", content)
            self.assertNotIn("aa:bb:cc:dd:ee:ff", content)
            self.assertNotIn("router.home", content)
        self.assertEqual(events[0]["message"], original_message)

    def test_bilingual_nav_widths_and_language_box_alignment(self) -> None:
        for lang in ("de", "en"):
            watchman.set_language(lang)
            for page in ("menu", "network", "files", "full", "live", "settings", "history"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    watchman.draw_nav_bar(page)
                line = ANSI_RE.sub("", buf.getvalue().splitlines()[0])
                self.assertLessEqual(len(line), 80, f"{lang}/{page} exceeded 80 cols: {line}")

        with mock.patch.object(watchman, "read_key", return_value="2"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                picked = watchman.language_select_screen()
        self.assertEqual(picked, "en")
        clean_lines = [ANSI_RE.sub("", l) for l in buf.getvalue().splitlines() if l.strip()]
        box_lines = [l for l in clean_lines if l.startswith(("  ╔", "  ║", "  ╚"))]
        card_lines = [l for l in clean_lines if l.startswith(("  ╭", "  │", "  ╰"))]
        self.assertEqual(len({len(l) for l in box_lines}), 1)
        self.assertEqual(len({len(l) for l in card_lines}), 1)


if __name__ == "__main__":
    unittest.main()
