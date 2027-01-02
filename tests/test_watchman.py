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
            watchman.INTEGRITY_FILE,
            watchman.read_arp_table,
            watchman._LANG,
            watchman._NOTIFICATIONS_ENABLED,
            watchman._BASELINE_INTEGRITY_COMPROMISED,
            watchman._BASELINE_INTEGRITY_WARNING,
        )
        watchman.DB_FILE = self.tmp / "watchman.db"
        watchman.DEVICES_FILE = self.tmp / "known_devices.json"
        watchman.BASELINE_FILE = self.tmp / "file_baseline.json"
        watchman.EVENTS_FILE = self.tmp / "watchman_events.jsonl"
        watchman.INTEGRITY_FILE = self.tmp / "watchman_integrity.json"
        watchman._BASELINE_INTEGRITY_COMPROMISED = False
        watchman._BASELINE_INTEGRITY_WARNING = ""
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
            watchman.INTEGRITY_FILE,
            watchman.read_arp_table,
            lang,
            notify,
            integrity_compromised,
            integrity_warning,
        ) = self._orig
        watchman.set_language(lang)
        watchman.set_notifications_enabled(notify)
        watchman._BASELINE_INTEGRITY_COMPROMISED = integrity_compromised
        watchman._BASELINE_INTEGRITY_WARNING = integrity_warning
        watchman._INITIALIZED_DBS.clear()
        watchman._ACTIVE_EVENT_KEYS.clear()
        self._tmpdir.cleanup()

    def test_main_menu_b_key_requests_restart(self) -> None:
        with (
            mock.patch.object(watchman, "clear_screen"),
            mock.patch.object(watchman, "draw_nav_bar"),
            mock.patch.object(watchman, "draw_header"),
            mock.patch.object(watchman, "format_watch_dirs_summary", return_value="folders"),
            mock.patch.object(watchman, "read_key", return_value="b"),
            mock.patch.object(watchman, "play_animated_banner") as play_banner,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = watchman.main_menu_screen(
                {"ping_subnet": False, "interval": 30, "watch_dirs": []}
            )
        self.assertEqual(result, "restart")
        play_banner.assert_not_called()

    def test_interactive_menu_restarts_after_restoring_terminal(self) -> None:
        events: list[str] = []
        with (
            mock.patch.object(watchman, "enter_alt_screen"),
            mock.patch.object(
                watchman,
                "exit_alt_screen",
                side_effect=lambda: events.append("exit"),
            ),
            mock.patch.object(watchman, "play_animated_banner"),
            mock.patch.object(watchman, "main_menu_screen", return_value="restart"),
            mock.patch.object(watchman.sys, "executable", "/test/python"),
            mock.patch.object(watchman.sys, "argv", ["watchman.py", "--lang", "de"]),
            mock.patch.object(
                watchman.os,
                "execv",
                side_effect=lambda *_args: events.append("exec"),
            ) as execv,
        ):
            result = watchman.interactive_menu({}, choose_language=False)
        self.assertEqual(result, 0)
        self.assertEqual(events, ["exit", "exec"])
        execv.assert_called_once_with(
            "/test/python",
            ["/test/python", "watchman.py", "--lang", "de"],
        )

    def test_live_watch_checks_files_more_often_than_network(self) -> None:
        state = {
            "interval": 30,
            "watch_dirs": [],
            "max_files": 500,
            "ignore_patterns": [],
            "ping_subnet": False,
            "network_target_mode": "auto",
            "network_target_value": "",
        }
        with (
            mock.patch.object(watchman.time, "monotonic", side_effect=[0, 0, 0, 0, 2, 2, 2]),
            mock.patch.object(watchman.time, "sleep", side_effect=[None, KeyboardInterrupt]),
            mock.patch.object(watchman, "run_network_check") as network_check,
            mock.patch.object(watchman, "run_file_checks") as file_check,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = watchman.run_live_watch(state)
        self.assertEqual(result, "menu")
        network_check.assert_called_once()
        self.assertEqual(file_check.call_count, 2)
        self.assertTrue(all(call.kwargs["quiet"] for call in file_check.call_args_list))

    def test_startup_inventory_collects_launch_agents_and_login_items(self) -> None:
        startup_dir = self.tmp / "LaunchAgents"
        startup_dir.mkdir()
        agent_path = startup_dir / "com.example.agent.plist"
        agent_path.write_bytes(b"invalid plist, still inventoried by hash")
        with mock.patch.object(
            watchman.subprocess,
            "run",
            return_value=mock.Mock(
                returncode=0,
                stdout="Login item\n    URL: file:///Applications/Example.app\n",
                stderr="",
            ),
        ):
            inventory, errors = watchman.collect_startup_inventory([startup_dir])
        self.assertFalse(errors)
        self.assertIn(f"launchd:{agent_path}", inventory)
        self.assertIn("login:file:///Applications/Example.app", inventory)

    def test_startup_audit_creates_baseline_then_reports_changes(self) -> None:
        baseline = {
            "launchd:/Users/test/agent.plist": {
                "fingerprint": "first",
                "label": "Agent",
            }
        }
        with mock.patch.object(watchman, "collect_startup_inventory", return_value=(baseline, [])):
            first = watchman.audit_startup_items()
            unchanged = watchman.audit_startup_items()
        self.assertEqual(first["status"], "unknown")
        self.assertIn("Baseline lokal gespeichert", first["detail"])
        self.assertEqual(unchanged["status"], "ok")

        updated = {
            **baseline,
            "login:file:///Applications/New.app": {
                "fingerprint": "second",
                "label": "New.app",
            },
        }
        with mock.patch.object(watchman, "collect_startup_inventory", return_value=(updated, [])):
            changed = watchman.audit_startup_items()
            unchanged_baseline = watchman.audit_startup_items()
            reset = watchman.audit_startup_items(reset_baseline=True)
            accepted = watchman.audit_startup_items()
        self.assertEqual(changed["status"], "needs_attention")
        self.assertIn("1 neu", changed["detail"])
        self.assertEqual(unchanged_baseline["status"], "needs_attention")
        self.assertEqual(reset["status"], "unknown")
        self.assertEqual(accepted["status"], "ok")

    def test_security_audit_events_are_saved_in_history(self) -> None:
        report: watchman.SecurityAuditReport = {
            "checked_at": "2027-01-02 00:00:00",
            "platform": "macOS",
            "read_only": True,
            "checks": [
                {
                    "id": "firewall",
                    "label": "Firewall",
                    "status": "needs_attention",
                    "detail": "disabled",
                    "recommendation": "Enable it.",
                }
            ],
            "summary": {"ok": 0, "needs_attention": 1, "unknown": 0, "unsupported": 0},
        }
        watchman.set_notifications_enabled(True)
        with mock.patch.object(watchman, "send_notification") as notify:
            watchman.record_security_audit(report)
        notify.assert_called_once()
        events = watchman.load_events(kind="security")
        self.assertEqual(len(events), 1)
        self.assertIn("Firewall: needs_attention", events[0]["message"])

    def test_cli_passes_optional_startup_audit_flags(self) -> None:
        report: watchman.SecurityAuditReport = {
            "checked_at": "2027-01-02 00:00:00",
            "platform": "macOS",
            "read_only": True,
            "checks": [],
            "summary": {"ok": 0, "needs_attention": 0, "unknown": 0, "unsupported": 0},
        }
        with (
            mock.patch.object(
                watchman.sys,
                "argv",
                [
                    "watchman.py",
                    "--security-audit",
                    "--startup-audit",
                    "--reset-startup-baseline",
                    "--notify",
                    "--json",
                ],
            ),
            mock.patch.object(watchman, "load_protected_directories_read_only", return_value=([], None)),
            mock.patch.object(watchman, "run_security_posture_check", return_value=report) as audit,
            mock.patch.object(watchman, "record_security_audit"),
            mock.patch.object(watchman, "set_notifications_enabled") as set_notifications,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = watchman.main()
        self.assertEqual(result, 0)
        audit.assert_called_once_with(
            [],
            include_startup_items=True,
            reset_startup_baseline=True,
        )
        set_notifications.assert_called_once_with(True)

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

    def test_macos_security_audit_reports_firewall_filevault_and_update_checks(self) -> None:
        results = [
            mock.Mock(returncode=0, stdout="Firewall is enabled. (State = 1)", stderr=""),
            mock.Mock(returncode=0, stdout="FileVault is Off.", stderr=""),
            mock.Mock(returncode=0, stdout="Automatic check is off", stderr=""),
        ]
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman.subprocess, "run", side_effect=results) as run,
        ):
            report = watchman.run_security_posture_check()

        self.assertEqual(
            [check["status"] for check in report["checks"]],
            ["ok", "needs_attention", "needs_attention"],
        )
        self.assertEqual(report["summary"]["ok"], 1)
        self.assertEqual(report["summary"]["needs_attention"], 2)
        self.assertEqual(watchman.security_posture_exit_code(report), 1)
        self.assertEqual(
            [call.args[0] for call in run.call_args_list],
            [
                ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
                ["fdesetup", "status"],
                ["softwareupdate", "--schedule"],
            ],
        )
        self.assertTrue(all(call.kwargs["check"] is False for call in run.call_args_list))

    def test_security_audit_unsupported_platform_runs_no_commands(self) -> None:
        with (
            mock.patch.object(watchman.sys, "platform", "linux"),
            mock.patch.object(watchman.subprocess, "run") as run,
        ):
            report = watchman.run_security_posture_check()
        self.assertEqual(report["summary"]["unsupported"], 3)
        self.assertEqual(watchman.security_posture_exit_code(report), 2)
        run.assert_not_called()

    def test_security_audit_reports_unknown_when_system_command_fails(self) -> None:
        results = [
            mock.Mock(returncode=1, stdout="", stderr="permission denied"),
            mock.Mock(returncode=1, stdout="", stderr="permission denied"),
            mock.Mock(returncode=1, stdout="", stderr="permission denied"),
        ]
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman.subprocess, "run", side_effect=results),
        ):
            report = watchman.run_security_posture_check()
        self.assertEqual(report["summary"]["unknown"], 3)
        self.assertEqual(watchman.security_posture_exit_code(report), 2)
        self.assertTrue(all("permission denied" in check["detail"] for check in report["checks"]))

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not portable to Windows")
    def test_protected_folder_audit_detects_group_or_other_write_bits(self) -> None:
        folder = self.tmp / "protected"
        folder.mkdir()
        file = folder / "shared.txt"
        file.write_text("test")
        file.chmod(0o666)
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman, "_count_macos_acl_entries", return_value=(0, True)),
        ):
            result = watchman.audit_protected_directory(str(folder))
        self.assertEqual(result["status"], "needs_attention")
        self.assertIn("andere 1", result["detail"])

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not portable to Windows")
    def test_protected_folder_audit_does_not_claim_acl_safety(self) -> None:
        folder = self.tmp / "private"
        folder.mkdir()
        folder.chmod(0o700)
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman, "_count_macos_acl_entries", return_value=(1, True)),
        ):
            result = watchman.audit_protected_directory(str(folder))
        self.assertEqual(result["status"], "unknown")
        self.assertIn("ACLs auf 1 Objekten", result["detail"])

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not portable to Windows")
    def test_protected_folder_audit_reports_clean_modes_when_no_acls_exist(self) -> None:
        folder = self.tmp / "private"
        folder.mkdir()
        folder.chmod(0o700)
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman, "_count_macos_acl_entries", return_value=(0, True)),
        ):
            result = watchman.audit_protected_directory(str(folder))
        self.assertEqual(result["status"], "ok")
        self.assertIn("Keine ACLs erkannt", result["detail"])

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not portable to Windows")
    def test_protected_folder_audit_marks_entry_limit_as_incomplete(self) -> None:
        folder = self.tmp / "private"
        folder.mkdir()
        (folder / "first.txt").write_text("first")
        (folder / "second.txt").write_text("second")
        folder.chmod(0o700)
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman, "MAX_PROTECTED_FOLDER_ENTRIES", 2),
            mock.patch.object(watchman, "_count_macos_acl_entries", return_value=(0, True)),
        ):
            result = watchman.audit_protected_directory(str(folder))
        self.assertEqual(result["status"], "unknown")
        self.assertIn("Limit erreicht: ja", result["detail"])
        self.assertIn("geprüft 2 Einträge", result["detail"])

    def test_macos_acl_audit_detects_acl_marker(self) -> None:
        with mock.patch.object(
            watchman.subprocess,
            "run",
            return_value=mock.Mock(
                returncode=0,
                stdout="-rw-r--r--+  1 user  staff  4 Jan  2 00:00 document.txt\n",
                stderr="",
            ),
        ) as run:
            count, complete = watchman._count_macos_acl_entries([Path("/Users/user/document.txt")])
        self.assertEqual(count, 1)
        self.assertTrue(complete)
        self.assertEqual(run.call_args.args[0][:2], ["/bin/ls", "-lde"])

    def test_protected_folder_profiles_persist_and_read_without_writes(self) -> None:
        folder = self.tmp / "protected"
        folder.mkdir()
        watchman.save_settings({"protected_dirs": [folder], "notifications": True})
        mtime_before = watchman.DB_FILE.stat().st_mtime_ns
        folders, error = watchman.load_protected_directories_read_only()
        notifications_enabled, notification_error = watchman.load_notifications_read_only()
        mtime_after = watchman.DB_FILE.stat().st_mtime_ns
        self.assertIsNone(error)
        self.assertIsNone(notification_error)
        self.assertEqual(folders, [str(folder)])
        self.assertTrue(notifications_enabled)
        self.assertEqual(mtime_before, mtime_after)

    def test_security_audit_cli_emits_json_without_loading_settings(self) -> None:
        report: watchman.SecurityAuditReport = {
            "checked_at": "2027-01-02 00:00:00",
            "platform": "macOS",
            "read_only": True,
            "checks": [],
            "summary": {"ok": 0, "needs_attention": 0, "unknown": 0, "unsupported": 0},
        }
        protected_folder = self.tmp / "protected"
        with (
            mock.patch.object(
                watchman.sys,
                "argv",
                ["watchman.py", "--security-audit", "--json", "--protect-dir", str(protected_folder)],
            ),
            mock.patch.object(watchman, "load_settings") as load_settings,
            mock.patch.object(
                watchman,
                "load_protected_directories_read_only",
                return_value=(["/saved/protected"], None),
            ),
            mock.patch.object(
                watchman,
                "load_notifications_read_only",
                return_value=(True, None),
            ),
            mock.patch.object(watchman, "set_notifications_enabled") as set_notifications,
            mock.patch.object(
                watchman,
                "run_security_posture_check",
                return_value=report,
            ) as audit,
            mock.patch.object(watchman, "record_security_audit") as log_audit,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            result = watchman.main()
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue()), report)
        load_settings.assert_not_called()
        audit.assert_called_once_with(
            ["/saved/protected", str(protected_folder)],
            include_startup_items=False,
            reset_startup_baseline=False,
        )
        set_notifications.assert_called_once_with(True)
        log_audit.assert_called_once_with(report)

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
                mock.patch.object(watchman, "read_arp_table", return_value={}),
            ):
                watchman.run_network_check(ping_subnet=True)
        ping_sweep.assert_called_once_with(interface)

    def test_network_check_uses_explicit_interface_for_sweep(self) -> None:
        interface = ipaddress.IPv4Interface("192.168.10.4/23")
        with contextlib.redirect_stdout(io.StringIO()):
            with (
                mock.patch.object(watchman, "detect_local_interface") as detect,
                mock.patch.object(watchman, "ping_local_subnet") as ping_sweep,
                mock.patch.object(watchman, "read_arp_table", return_value={}),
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
                mock.patch.object(watchman, "read_arp_table", return_value={}),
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
        self.assertIn("Geräte 0", scans[0]["message"])
        self.assertIn("neu 0", scans[0]["message"])
        self.assertEqual(watchman.load_history_events(kind="network"), scans)

    def test_network_scan_history_retention_and_clear(self) -> None:
        with mock.patch.object(watchman, "MAX_NETWORK_SCANS", 2):
            for idx in range(3):
                watchman.record_network_scan(
                    f"192.168.{idx}.0/24",
                    "subnet",
                    "completed",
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

    def test_subnet_cli_runs_only_network_check_with_selected_cidr(self) -> None:
        interface = ipaddress.IPv4Interface("192.168.5.0/24")
        with (
            mock.patch.object(watchman.sys, "argv", ["watchman.py", "--subnet", "192.168.5.0/24"]),
            mock.patch.object(
                watchman,
                "load_settings",
                return_value={"network_target_mode": "interface", "network_target_value": "eth0"},
            ),
            mock.patch.object(watchman, "run_network_check", return_value=(0, 0)) as network_check,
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
            mock.patch.object(watchman, "run_network_check", return_value=(0, 0)) as network_check,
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

    def test_existing_database_adds_text_snapshot_column(self) -> None:
        conn = sqlite3.connect(str(watchman.DB_FILE))
        conn.execute(
            "CREATE TABLE file_baselines (folder TEXT NOT NULL, rel_path TEXT NOT NULL, "
            "sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT -1, mtime_ns INTEGER NOT NULL DEFAULT -1, "
            "PRIMARY KEY (folder, rel_path))"
        )
        conn.commit()
        conn.close()
        watchman._INITIALIZED_DBS.clear()

        with watchman._db_session() as migrated:
            columns = {
                row["name"] for row in migrated.execute("PRAGMA table_info(file_baselines)").fetchall()
            }

        self.assertIn("text_snapshot", columns)

    def test_existing_database_adds_event_acknowledgement_columns(self) -> None:
        conn = sqlite3.connect(str(watchman.DB_FILE))
        conn.execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
            "kind TEXT NOT NULL, level TEXT NOT NULL, message TEXT NOT NULL)"
        )
        conn.commit()
        conn.close()
        watchman._INITIALIZED_DBS.clear()

        with watchman._db_session() as migrated:
            columns = {row["name"] for row in migrated.execute("PRAGMA table_info(events)").fetchall()}

        self.assertTrue({"event_key", "active", "acknowledged_at"}.issubset(columns))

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

    def test_alert_acknowledgement_is_persisted_until_event_resolves(self) -> None:
        watchman.record_event("files", "alert", "Changed file", event_key="file:/tmp:x.txt")
        event = watchman.load_events(include_status=True)[0]
        event_id = event["id"]

        self.assertTrue(watchman.acknowledge_event(event_id))
        self.assertFalse(watchman.acknowledge_event(event_id))
        self.assertEqual(watchman.load_events(include_status=True)[0]["acknowledged_at"] is not None, True)

        watchman.record_event("files", "alert", "Changed file again", event_key="file:/tmp:x.txt")
        self.assertEqual(watchman.count_events(), 1)
        watchman.clear_event_keys("file:/tmp:")
        watchman.record_event("files", "alert", "Changed file again", event_key="file:/tmp:x.txt")

        events = watchman.load_events(include_status=True)
        self.assertEqual(len(events), 2)
        self.assertFalse(events[0]["active"])
        self.assertTrue(events[1]["active"])
        self.assertIsNone(events[1]["acknowledged_at"])

    def test_file_changes_send_one_grouped_notification_per_scan(self) -> None:
        folder = self.tmp / "grouped"
        folder.mkdir()
        (folder / "modified.txt").write_text("before")
        (folder / "deleted.txt").write_text("before")
        with contextlib.redirect_stdout(io.StringIO()):
            watchman.run_file_check(folder)

        (folder / "modified.txt").write_text("after")
        (folder / "added.txt").write_text("new")
        (folder / "deleted.txt").unlink()
        watchman.set_notifications_enabled(True)
        with (
            mock.patch.object(watchman, "send_notification", return_value=True) as notify,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            watchman.run_file_check(folder)

        notify.assert_called_once()
        self.assertIn("3", notify.call_args.args[1])

    def test_baseline_reset_preview_reports_current_devices_and_file_baselines(self) -> None:
        folder = self.tmp / "watched"
        folder.mkdir()
        watchman.save_devices({"aa:bb:cc:dd:ee:01": {"ip": "192.168.1.2", "hostname": ""}})
        watchman.save_folder_baseline(
            str(folder.resolve()),
            {"tracked.txt": {"sha256": "digest", "size": 6, "mtime_ns": 10}},
        )
        current = {
            "aa:bb:cc:dd:ee:01": {"ip": "192.168.1.3", "hostname": ""},
            "aa:bb:cc:dd:ee:02": {"ip": "192.168.1.4", "hostname": ""},
        }
        with mock.patch.object(watchman, "read_arp_table", return_value=current):
            preview = watchman.preview_baseline_reset([folder])

        self.assertEqual(preview["network"]["known_devices"], 1)
        self.assertEqual(preview["network"]["visible_devices"], 2)
        self.assertEqual(preview["network"]["new_devices"], ["192.168.1.4 aa:bb:cc:dd:ee:02"])
        self.assertEqual(preview["network"]["changed_ips"], ["aa:bb:cc:dd:ee:01: 192.168.1.2 -> 192.168.1.3"])
        self.assertEqual(preview["files"][0]["previous_files"], 1)

    def test_reset_baseline_cli_requires_confirmation_flag(self) -> None:
        with (
            mock.patch.object(watchman.sys, "argv", ["watchman.py", "--reset-baseline"]),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as raised,
        ):
            watchman.main()
        self.assertEqual(raised.exception.code, 2)

    def test_confirmed_json_baseline_reset_keeps_stdout_valid_json(self) -> None:
        folder = self.tmp / "watched-cli"
        folder.mkdir()
        output = io.StringIO()
        with (
            mock.patch.object(
                watchman.sys,
                "argv",
                [
                    "watchman.py",
                    "--files",
                    "--dir",
                    str(folder),
                    "--reset-baseline",
                    "--confirm-reset-baseline",
                    "--json",
                ],
            ),
            mock.patch.object(watchman, "run_file_checks", return_value=(0, 0, False)) as run_files,
            mock.patch.object(watchman, "verify_baseline_integrity", return_value=[]),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(watchman.main(), 0)

        payload = json.loads(output.getvalue())
        self.assertEqual(payload["baseline_reset_preview"]["files"][0]["folder"], str(folder.resolve()))
        run_files.assert_called_once()
        self.assertTrue(run_files.call_args.kwargs["reset"])

    def test_json_baseline_preview_is_read_only(self) -> None:
        folder = self.tmp / "preview-only"
        folder.mkdir()
        output = io.StringIO()
        with (
            mock.patch.object(
                watchman.sys,
                "argv",
                ["watchman.py", "--files", "--dir", str(folder), "--preview-reset-baseline", "--json"],
            ),
            mock.patch.object(watchman, "run_file_checks") as run_files,
            mock.patch.object(watchman, "verify_baseline_integrity", return_value=[]),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(watchman.main(), 0)

        payload = json.loads(output.getvalue())
        self.assertIn("baseline_reset_preview", payload)
        run_files.assert_not_called()

    def test_linux_autostart_creates_and_removes_user_service(self) -> None:
        service = self.tmp / "systemd" / "watchman.service"
        expected_command = (
            f"ExecStart={watchman.quote_systemd_argument(str(Path(watchman.sys.executable).resolve()))} "
            f"{watchman.quote_systemd_argument(str((self.tmp / 'watchman.py').resolve()))} --watch 42"
        )
        with (
            mock.patch.object(watchman.sys, "platform", "linux"),
            mock.patch.object(watchman, "BASE_DIR", self.tmp),
            mock.patch.object(watchman, "autostart_config_path", return_value=service),
            mock.patch.object(watchman.subprocess, "run") as run,
        ):
            result = watchman.manage_autostart("install", 42)
            self.assertIn(expected_command, service.read_text())
            self.assertEqual(run.call_count, 2)
            run.return_value = mock.Mock(returncode=0, stderr="", stdout="")
            self.assertIn("entfernt", watchman.manage_autostart("remove"))

        self.assertFalse(service.exists())
        self.assertEqual(run.call_count, 4)
        self.assertIn("installiert", result)

    def test_macos_autostart_writes_launch_agent(self) -> None:
        agent = self.tmp / "LaunchAgents" / "watchman.plist"
        with (
            mock.patch.object(watchman.sys, "platform", "darwin"),
            mock.patch.object(watchman.sys, "executable", "/usr/bin/python3"),
            mock.patch.object(watchman.os, "getuid", return_value=501, create=True),
            mock.patch.object(watchman, "BASE_DIR", self.tmp),
            mock.patch.object(watchman, "autostart_config_path", return_value=agent),
            mock.patch.object(
                watchman.subprocess,
                "run",
                side_effect=[
                    mock.Mock(returncode=1, stderr="", stdout=""),
                    mock.Mock(returncode=0, stderr="", stdout=""),
                ],
            ) as run,
        ):
            result = watchman.manage_autostart("install", 20)
            payload = watchman.plistlib.loads(agent.read_bytes())

        self.assertEqual(payload["Label"], "com.watchman.security-monitor")
        self.assertEqual(payload["ProgramArguments"][-2:], ["--watch", "20"])
        self.assertEqual(run.call_count, 2)
        self.assertIn("installiert", result)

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

    def test_large_file_change_list_can_be_skipped_without_losing_events(self) -> None:
        folder = self.tmp / "many-changes"
        folder.mkdir()
        paths = [folder / f"file-{index}.txt" for index in range(watchman.FILE_LIST_SKIP_THRESHOLD)]
        for path in paths:
            path.write_text("tracked")
        with contextlib.redirect_stdout(io.StringIO()):
            watchman.run_file_check(folder)
        for path in paths:
            path.unlink()

        skip = mock.Mock(return_value=True)
        output = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            mock.patch.object(watchman, "play_file_list_sweep") as sweep,
        ):
            result = watchman.run_file_check(folder, skip_large_file_list=skip)

        self.assertEqual(result, (0, watchman.FILE_LIST_SKIP_THRESHOLD, False))
        skip.assert_called_once_with(watchman.FILE_LIST_SKIP_THRESHOLD)
        sweep.assert_called_once_with(watchman.FILE_LIST_SKIP_THRESHOLD)
        self.assertIn("Dateiliste übersprungen", output.getvalue())
        self.assertNotIn("[GELÖSCHT]", output.getvalue())
        file_events = watchman.load_history_events(kind="files")
        self.assertEqual(sum(event["level"] == "warn" for event in file_events), watchman.FILE_LIST_SKIP_THRESHOLD)

    def test_folder_browser_navigates_to_selected_directory(self) -> None:
        start = self.tmp / "browse"
        (start / "alpha").mkdir(parents=True)
        (start / "beta").mkdir()
        with (
            mock.patch.object(watchman, "read_key", side_effect=["down", "right", "a"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            selected = watchman.browse_for_folder(start)
        self.assertEqual(selected, (start / "beta").resolve())

    def test_arrow_escape_sequences_support_standard_and_modified_keys(self) -> None:
        self.assertEqual(watchman.decode_arrow_sequence("[", "A"), "up")
        self.assertEqual(watchman.decode_arrow_sequence("[", "1;2B"), "down")
        self.assertEqual(watchman.decode_arrow_sequence("O", "C"), "right")
        self.assertEqual(watchman.decode_arrow_sequence("O", "D"), "left")

    @unittest.skipUnless(hasattr(os, "openpty"), "requires a pseudo-terminal")
    def test_folder_browser_reads_arrow_sequences_from_tty(self) -> None:
        import pty

        start = self.tmp / "tty-browser"
        (start / "alpha").mkdir(parents=True)
        (start / "beta").mkdir()
        master_fd, slave_fd = pty.openpty()
        try:
            watchman.tty.setraw(slave_fd)
            os.write(master_fd, b"\x1b[B\x1b[Ca")
            with os.fdopen(slave_fd, "r", encoding="utf-8", buffering=8192) as terminal_input:
                with (
                    mock.patch.object(watchman.sys, "stdin", terminal_input),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    selected = watchman.browse_for_folder(start)
        finally:
            os.close(master_fd)
        self.assertEqual(selected, (start / "beta").resolve())

    def test_watched_and_protected_folder_add_use_browser(self) -> None:
        watched = self.tmp / "watched"
        protected = self.tmp / "protected"
        watched.mkdir()
        protected.mkdir()
        state = {"watch_dirs": [watched]}
        with (
            mock.patch.object(watchman, "browse_for_folder", return_value=protected) as browser,
            mock.patch.object(watchman, "read_key", side_effect=["+", "enter"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            watchman.prompt_watch_dirs(state)
        self.assertIn(protected, state["watch_dirs"])
        browser.assert_called_once_with(nav_page="files")

        with (
            mock.patch.object(watchman, "browse_for_folder", return_value=watched) as browser,
            mock.patch.object(watchman, "read_key", side_effect=["+", "enter"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            watchman.prompt_protected_dirs(state)
        self.assertEqual(state["protected_dirs"], [watched])
        browser.assert_called_once_with(nav_page="settings")

    def test_folder_scan_reports_progress_for_each_scanned_file(self) -> None:
        folder = self.tmp / "progress"
        folder.mkdir()
        (folder / "a.txt").write_text("a")
        (folder / "b.txt").write_text("b")
        progress: list[int] = []
        watchman.scan_folder(folder, progress_callback=progress.append)
        self.assertEqual(progress, [1, 2])

    def test_file_scan_animation_starts_only_after_a_delay(self) -> None:
        class TtyBuffer(io.StringIO):
            def isatty(self) -> bool:
                return True

        output = TtyBuffer()
        with (
            mock.patch.object(watchman.sys, "stdout", output),
            mock.patch.object(watchman.time, "monotonic", side_effect=[0.0, 0.1, 0.5]),
        ):
            progress = watchman.make_file_scan_progress()
            progress(1)
            self.assertEqual(output.getvalue(), "")
            progress(2)
        self.assertIn("Dateisuche läuft · 2", output.getvalue())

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

    def test_default_file_limit_includes_more_than_500_files(self) -> None:
        folder = self.tmp / "default-limit"
        folder.mkdir()
        for index in range(501):
            (folder / f"file-{index}.txt").write_text("x")

        entries, truncated, _ = watchman.scan_folder(folder)

        self.assertEqual(len(entries), 501)
        self.assertFalse(truncated)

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

    def test_unreadable_file_preserves_baseline_and_last_complete_scan(self) -> None:
        folder = self.tmp / "unreadable"
        folder.mkdir()
        unreadable = folder / "unreadable.txt"
        unreadable.write_text("before")
        (folder / "readable.txt").write_text("steady")
        folder_key = str(folder.resolve())

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(folder), (2, 0, False))
        baseline_before = watchman.load_folder_baseline(folder_key)
        status_before = watchman.load_file_scan_status(folder_key)
        unreadable.write_text("changed")
        future = time.time() + 10
        os.utime(unreadable, (future, future))
        real_hash_file = watchman.hash_file

        def fail_one_file(path: Path, capture_text_snapshot: bool = False):
            if path.name == "unreadable.txt":
                return None, None
            return real_hash_file(path, capture_text_snapshot)

        with (
            mock.patch.object(watchman, "hash_file", side_effect=fail_one_file),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(watchman.run_file_check(folder), (1, 0, True))

        status_after = watchman.load_file_scan_status(folder_key)
        self.assertEqual(watchman.load_folder_baseline(folder_key), baseline_before)
        self.assertEqual(status_after["last_success_at"], status_before["last_success_at"])
        self.assertEqual(status_after["unreadable"], 1)
        self.assertIn("unvollständig", output.getvalue())

    def test_text_snapshots_are_opt_in_and_diff_is_displayed(self) -> None:
        folder = self.tmp / "text-diffs"
        folder.mkdir()
        text_file = folder / "notes.txt"
        text_file.write_text("first line\n")
        large_file = folder / "large.txt"
        large_file.write_text("x" * (watchman.MAX_TEXT_SNAPSHOT_BYTES + 1))

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(folder), (2, 0, False))
        folder_key = str(folder.resolve())
        self.assertNotIn("text_snapshot", watchman.load_folder_baseline(folder_key)["notes.txt"])

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_file_check(folder, show_text_diffs=True), (2, 0, False))
        baseline = watchman.load_folder_baseline(folder_key)
        self.assertEqual(baseline["notes.txt"]["text_snapshot"], "first line\n")
        self.assertNotIn("text_snapshot", baseline["large.txt"])

        text_file.write_text("second line\n")
        future = time.time() + 10
        os.utime(text_file, (future, future))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(watchman.run_file_check(folder, show_text_diffs=True), (2, 1, False))
        self.assertIn("-first line", output.getvalue())
        self.assertIn("+second line", output.getvalue())

    def test_text_snapshots_normalize_windows_newlines(self) -> None:
        path = self.tmp / "windows-newlines.txt"
        path.write_bytes(b"first line\r\nsecond line\r")

        digest, snapshot = watchman.hash_file(path, capture_text_snapshot=True)

        self.assertIsNotNone(digest)
        self.assertEqual(snapshot, "first line\nsecond line\n")

    def test_integrity_seal_detects_baseline_changes_and_can_be_reaccepted(self) -> None:
        folder = self.tmp / "sealed"
        folder.mkdir()
        path = folder / "tracked.txt"
        path.write_text("original")
        folder_key = str(folder.resolve())
        entries, _, _ = watchman.scan_folder(folder)
        watchman.save_folder_baseline(folder_key, entries)

        with watchman._db_session() as conn:
            conn.execute(
                "UPDATE file_baselines SET sha256 = ? WHERE folder = ? AND rel_path = ?",
                ("0" * 64, folder_key, "tracked.txt"),
            )
        issues = watchman.verify_baseline_integrity(db_was_present=True)
        self.assertTrue(issues)
        self.assertTrue(watchman._BASELINE_INTEGRITY_COMPROMISED)
        self.assertIn("integrität", watchman._BASELINE_INTEGRITY_WARNING.lower())

        watchman.update_baseline_integrity_seal(accept_current=True)
        self.assertEqual(watchman.verify_baseline_integrity(db_was_present=True), [])

    def test_integrity_seal_warns_when_database_disappears(self) -> None:
        folder = self.tmp / "sealed-missing-db"
        folder.mkdir()
        (folder / "tracked.txt").write_text("original")
        entries, _, _ = watchman.scan_folder(folder)
        watchman.save_folder_baseline(str(folder.resolve()), entries)
        self.assertTrue(watchman.INTEGRITY_FILE.exists())

        watchman.DB_FILE.unlink()
        watchman._INITIALIZED_DBS.clear()
        issues = watchman.verify_baseline_integrity(db_was_present=False)

        self.assertTrue(any("fehlte" in issue for issue in issues))
        self.assertTrue(watchman._BASELINE_INTEGRITY_COMPROMISED)

    def test_network_alerts_persist_and_aliases_survive_reset(self) -> None:
        watchman.read_arp_table = lambda: {"aa:bb:cc:dd:ee:01": {"ip": "192.168.1.1", "hostname": "fritz.box"}}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_network_check(False), (1, 0))
        watchman.upsert_device("aa:bb:cc:dd:ee:01", "192.168.1.1", "fritz.box", "Router")

        watchman.read_arp_table = lambda: {
            "aa:bb:cc:dd:ee:01": {"ip": "192.168.1.1", "hostname": "fritz.box"},
            "aa:bb:cc:dd:ee:02": {"ip": "192.168.1.42", "hostname": "guest"},
            "aa:bb:cc:dd:ee:03": {"ip": "192.168.1.43", "hostname": "guest-two"},
        }
        watchman.set_notifications_enabled(True)
        with (
            mock.patch.object(watchman, "send_notification", return_value=True) as notify,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(watchman.run_network_check(False), (3, 2))
            self.assertEqual(watchman.run_network_check(False), (3, 2))
        notify.assert_called_once()
        alerts = watchman.load_events(kind="network", alerts_only=True)
        self.assertEqual(len(alerts), 2)

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watchman.run_network_check(False, reset=True), (3, 0))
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
            "event_watch": True,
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
        self.assertTrue(loaded["event_watch"])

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
