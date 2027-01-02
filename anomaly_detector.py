#!/usr/bin/env python3
"""
Watchman Anomaly & Brute-Force Detector (stdlib-only, cross-platform).
----------------------------------------------------------------------
Read-only analyzer for authentication logs on macOS, Linux, Windows, or custom
log files (--auth-log). Detects brute-force bursts, password spraying,
suspicious login success after repeated failures, and correlates them with
recent Watchman file-integrity alerts.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, TypedDict

AuthOutcome = Literal["failed", "success"]
FindingSeverity = Literal["critical", "high", "medium", "info"]
AuditStatus = Literal["ok", "needs_attention", "unknown", "unsupported"]

DEFAULT_WINDOW_SECONDS = 300
DEFAULT_FAILED_THRESHOLD = 5
DEFAULT_SPRAY_USER_THRESHOLD = 3
DEFAULT_CORRELATION_WINDOW_SECONDS = 600
MAX_LOG_LINES = 50_000


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    outcome: AuthOutcome
    service: str
    user: str
    source_ip: str
    raw_message: str


class AnomalyFinding(TypedDict):
    id: str
    kind: str
    severity: FindingSeverity
    source_ip: str
    user: str
    count: int
    first_seen: str
    last_seen: str
    detail_de: str
    detail_en: str
    correlated_files: list[str]


class AnomalyReport(TypedDict):
    checked_at: str
    platform: str
    source: str
    status: AuditStatus
    read_only: bool
    window_seconds: int
    threshold: int
    events_parsed: int
    failed_count: int
    success_count: int
    findings: list[AnomalyFinding]
    summary: dict[FindingSeverity, int]
    note: str


# ---------------------------------------------------------------------------
# Timestamp & Log-Line Parsing
# ---------------------------------------------------------------------------

_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s*(?P<msg>.+)$"
)
_ISO_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\S+\s+"
    r"(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s*(?P<msg>.+)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?:password|publickey|keyboard-interactive(?:/pam)?|none)\s+for\s+"
    r"(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)
_SSH_AUTH_FAIL_RE = re.compile(
    r"authentication\s+failure;.*\buser=(?P<user>[^\s;]+)",
    re.IGNORECASE,
)
_RHOST_RE = re.compile(r"\brhost=(?P<ip>[0-9a-fA-F:.]+)", re.IGNORECASE)
_SUDO_FAIL_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*(?:\d+\s+incorrect\s+password\s+attempts|authentication\s+failure)",
    re.IGNORECASE,
)
_WIN_IP_RE = re.compile(r"Source Network Address:\s*(?P<ip>[0-9a-fA-F:.]+)", re.IGNORECASE)
_WIN_USER_RE = re.compile(r"Account Name:\s*(?P<user>[^\r\n]+)", re.IGNORECASE)
_WIN_LOGON_TYPE_RE = re.compile(r"Logon Type:\s*(?P<ltype>\d+)", re.IGNORECASE)


def _normalize_ts(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone().replace(tzinfo=None)
    return dt


def _parse_iso_timestamp(raw: str) -> datetime | None:
    candidate = raw.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    # Handle compact timezone offsets like +0100 -> +01:00 for Python 3.10
    if re.search(r"[+-]\d{4}$", candidate):
        candidate = f"{candidate[:-2]}:{candidate[-2:]}"
    try:
        return _normalize_ts(datetime.fromisoformat(candidate))
    except ValueError:
        # Handle fractional seconds longer than 6 digits (e.g. macOS log show)
        m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", candidate)
        if not m:
            return None
        trimmed = f"{m.group(1)}.{m.group(2)[:6]}{m.group(3)}"
        try:
            return _normalize_ts(datetime.fromisoformat(trimmed))
        except ValueError:
            return None


def _parse_syslog_timestamp(raw: str, reference_year: int) -> datetime | None:
    normalized = " ".join(raw.split())
    try:
        parsed = datetime.strptime(f"{reference_year} {normalized}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    # Guard against year wrap-around (e.g., Dec logs read in Jan)
    now = datetime.now()
    if parsed > now + timedelta(days=2):
        parsed = parsed.replace(year=reference_year - 1)
    return parsed


def _classify_message(
    timestamp: datetime,
    service: str,
    message: str,
) -> AuthEvent | None:
    match = _SSH_ACCEPTED_RE.search(message)
    if match:
        return AuthEvent(
            timestamp=timestamp,
            outcome="success",
            service=service,
            user=match.group("user"),
            source_ip=match.group("ip"),
            raw_message=message.strip(),
        )

    match = _SSH_FAILED_RE.search(message)
    if match:
        return AuthEvent(
            timestamp=timestamp,
            outcome="failed",
            service=service,
            user=match.group("user"),
            source_ip=match.group("ip"),
            raw_message=message.strip(),
        )

    match = _SSH_INVALID_USER_RE.search(message)
    if match:
        return AuthEvent(
            timestamp=timestamp,
            outcome="failed",
            service=service,
            user=match.group("user"),
            source_ip=match.group("ip"),
            raw_message=message.strip(),
        )

    if "sudo" in service.lower():
        match = _SUDO_FAIL_RE.search(message)
        if match:
            return AuthEvent(
                timestamp=timestamp,
                outcome="failed",
                service=service,
                user=match.group("user"),
                source_ip="local",
                raw_message=message.strip(),
            )

    match = _SSH_AUTH_FAIL_RE.search(message)
    if match:
        rhost_match = _RHOST_RE.search(message)
        return AuthEvent(
            timestamp=timestamp,
            outcome="failed",
            service=service,
            user=match.group("user") or "unknown",
            source_ip=rhost_match.group("ip") if rhost_match else "local",
            raw_message=message.strip(),
        )

    # macOS loginwindow / screensaver / sudo generic failures
    low_msg = message.lower()
    if any(
        token in low_msg
        for token in (
            "authentication failed",
            "incorrect password",
            "failed to authenticate",
            "auth failed",
        )
    ):
        ip_match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", message)
        user_match = re.search(r"\buser[=:\s]+([A-Za-z0-9_.-]+)", message, re.IGNORECASE)
        return AuthEvent(
            timestamp=timestamp,
            outcome="failed",
            service=service,
            user=user_match.group(1) if user_match else "unknown",
            source_ip=ip_match.group(1) if ip_match else "local",
            raw_message=message.strip(),
        )

    return None


def parse_syslog_lines(
    lines: list[str],
    reference_year: int | None = None,
) -> list[AuthEvent]:
    """Parses classic syslog or ISO-8601 auth log lines into structured AuthEvents."""
    year = reference_year if reference_year is not None else datetime.now().year
    events: list[AuthEvent] = []
    for line in lines[:MAX_LOG_LINES]:
        stripped = line.strip()
        if not stripped:
            continue
        iso_match = _ISO_PREFIX_RE.match(stripped)
        if iso_match:
            ts = _parse_iso_timestamp(iso_match.group("ts"))
            if ts is None:
                continue
            event = _classify_message(ts, iso_match.group("proc"), iso_match.group("msg"))
            if event is not None:
                events.append(event)
            continue

        sys_match = _SYSLOG_PREFIX_RE.match(stripped)
        if sys_match:
            ts = _parse_syslog_timestamp(sys_match.group("ts"), year)
            if ts is None:
                continue
            event = _classify_message(ts, sys_match.group("proc"), sys_match.group("msg"))
            if event is not None:
                events.append(event)
    return events


def parse_macos_ndjson(raw_output: str) -> list[AuthEvent]:
    """Parses `log show --style ndjson` output into AuthEvents."""
    events: list[AuthEvent] = []
    for line in raw_output.splitlines()[:MAX_LOG_LINES]:
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        ts_raw = item.get("timestamp")
        msg = item.get("eventMessage")
        proc_path = str(item.get("processImagePath") or item.get("subsystem") or "macos")
        if not isinstance(ts_raw, str) or not isinstance(msg, str):
            continue
        ts = _parse_iso_timestamp(ts_raw)
        if ts is None:
            continue
        service = Path(proc_path).name or "macos"
        event = _classify_message(ts, service, msg)
        if event is not None:
            events.append(event)
    return events


def parse_windows_events_json(raw_output: str) -> list[AuthEvent]:
    """Parses PowerShell `Get-WinEvent ... | ConvertTo-Json` output into AuthEvents."""
    stripped = raw_output.strip()
    if not stripped:
        return []
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return []
    records = data if isinstance(data, list) else [data]
    events: list[AuthEvent] = []
    for rec in records[:MAX_LOG_LINES]:
        if not isinstance(rec, dict):
            continue
        event_id = rec.get("Id")
        if event_id not in (4624, 4625):
            continue
        message = str(rec.get("Message") or "")
        time_raw = rec.get("TimeCreated")
        ts: datetime | None = None
        if isinstance(time_raw, str):
            # PowerShell /Date(1700000000000)/ or ISO timestamp
            ms_match = re.match(r"^/Date\((\d+)\)/$", time_raw)
            if ms_match:
                ts = datetime.fromtimestamp(int(ms_match.group(1)) / 1000.0)
            else:
                ts = _parse_iso_timestamp(time_raw)
        if ts is None:
            continue

        if event_id == 4624:
            ltype_match = _WIN_LOGON_TYPE_RE.search(message)
            if ltype_match and ltype_match.group("ltype") not in {"2", "3", "10"}:
                continue

        users = [m.group("user").strip() for m in _WIN_USER_RE.finditer(message)]
        target_user = users[1] if len(users) >= 2 else (users[0] if users else "unknown")
        ip_match = _WIN_IP_RE.search(message)
        source_ip = ip_match.group("ip").strip() if ip_match else "local"
        if source_ip in {"-", "::1", ""}:
            source_ip = "local"

        events.append(
            AuthEvent(
                timestamp=ts,
                outcome="failed" if event_id == 4625 else "success",
                service="windows-logon",
                user=target_user,
                source_ip=source_ip,
                raw_message=message.splitlines()[0].strip() if message else f"Event {event_id}",
            )
        )
    return events


# ---------------------------------------------------------------------------
# Cross-Platform Read-Only Log Collection
# ---------------------------------------------------------------------------


def collect_auth_events(
    *,
    log_path: Path | None = None,
    lookback_minutes: int = 60,
    platform_name: str | None = None,
) -> tuple[list[AuthEvent], str, AuditStatus, str]:
    """
    Collects auth events read-only without requesting privilege elevation.
    Returns (events, source_description, collection_status, note).
    """
    lookback = max(5, lookback_minutes)

    if log_path is not None:
        resolved = log_path.expanduser()
        if not resolved.exists() or not resolved.is_file():
            return ([], str(resolved), "unknown", f"Log file not found: {resolved}")
        try:
            content = resolved.read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            return ([], str(resolved), "unknown", f"Could not read log file: {error}")
        events = parse_syslog_lines(content.splitlines()[-MAX_LOG_LINES:])
        return (events, str(resolved), "ok", "")

    plat = platform_name if platform_name is not None else sys.platform

    if plat == "darwin":
        cmd = [
            "log",
            "show",
            "--style",
            "ndjson",
            "--last",
            f"{lookback}m",
            "--predicate",
            'process == "sshd" OR process == "sudo" OR process == "loginwindow" OR process == "screensaverengine"',
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            return ([], "macOS Unified Log", "unknown", f"log show unavailable: {error}")
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip().splitlines()
            detail = err[0] if err else f"exit code {proc.returncode}"
            return ([], "macOS Unified Log", "unknown", f"log show failed: {detail}")
        return (parse_macos_ndjson(proc.stdout), "macOS Unified Log", "ok", "")

    if plat.startswith("linux"):
        for candidate in (Path("/var/log/auth.log"), Path("/var/log/secure")):
            if candidate.exists():
                try:
                    content = candidate.read_text(encoding="utf-8", errors="replace")
                    events = parse_syslog_lines(content.splitlines()[-MAX_LOG_LINES:])
                    return (events, str(candidate), "ok", "")
                except OSError:
                    continue
        cmd = [
            "journalctl",
            "--no-pager",
            "--since",
            f"{lookback} minutes ago",
            "-o",
            "short-iso",
            "_COMM=sshd",
            "+",
            "_COMM=sudo",
            "+",
            "_COMM=login",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            return ([], "journalctl", "unknown", f"No readable auth log or journalctl: {error}")
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip().splitlines()
            detail = err[0] if err else f"exit code {proc.returncode}"
            return ([], "journalctl", "unknown", f"journalctl unavailable: {detail}")
        return (parse_syslog_lines(proc.stdout.splitlines()), "journalctl", "ok", "")

    if plat == "win32":
        ps_script = (
            f"$since = (Get-Date).AddMinutes(-{lookback}); "
            "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=@(4624,4625); StartTime=$since} "
            "-ErrorAction Stop | Select-Object Id,TimeCreated,Message | ConvertTo-Json -Compress"
        )
        cmd = ["powershell", "-NoProfile", "-Command", ps_script]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            return ([], "Windows Security Event Log", "unknown", f"PowerShell unavailable: {error}")
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip().splitlines()
            detail = err[0] if err else f"exit code {proc.returncode}"
            return (
                [],
                "Windows Security Event Log",
                "unknown",
                f"Windows Security Event Log not readable (may require elevated rights): {detail}",
            )
        return (parse_windows_events_json(proc.stdout), "Windows Security Event Log", "ok", "")

    return ([], plat, "unsupported", f"Unsupported platform: {plat}")


# ---------------------------------------------------------------------------
# Sliding-Window Anomaly & Brute-Force Analysis + File-Change Correlation
# ---------------------------------------------------------------------------


def _parse_event_timestamp(raw: str) -> datetime | None:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(raw.strip(), fmt)
        except ValueError:
            continue
    return _parse_iso_timestamp(raw)


def _prune_deque(window: deque[AuthEvent], current_ts: datetime, window_seconds: int) -> None:
    cutoff = current_ts - timedelta(seconds=window_seconds)
    while window and window[0].timestamp < cutoff:
        window.popleft()


def _format_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def analyze_auth_events(
    events: list[AuthEvent],
    *,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    failed_threshold: int = DEFAULT_FAILED_THRESHOLD,
    spray_user_threshold: int = DEFAULT_SPRAY_USER_THRESHOLD,
    recent_file_events: list[dict[str, object]] | None = None,
    correlation_window_seconds: int = DEFAULT_CORRELATION_WINDOW_SECONDS,
    source: str = "auth-log",
    collection_status: AuditStatus = "ok",
    note: str = "",
) -> AnomalyReport:
    """Runs sliding-window brute-force/spray detection and correlates with FIM alerts."""
    win_sec = max(10, window_seconds)
    fail_thr = max(2, failed_threshold)
    spray_thr = max(2, spray_user_threshold)
    corr_win_sec = max(30, correlation_window_seconds)

    ordered = sorted(events, key=lambda e: e.timestamp)
    ip_failures: dict[str, deque[AuthEvent]] = defaultdict(deque)
    user_failures: dict[str, deque[AuthEvent]] = defaultdict(deque)
    findings_by_id: dict[str, AnomalyFinding] = {}

    # Parse Watchman file-integrity alert events once for correlation
    parsed_file_alerts: list[tuple[datetime, str]] = []
    if recent_file_events:
        for item in recent_file_events:
            ts_str = str(item.get("timestamp") or "")
            msg = str(item.get("message") or "")
            ts = _parse_event_timestamp(ts_str)
            if ts is not None and msg:
                parsed_file_alerts.append((ts, msg))

    failed_count = 0
    success_count = 0
    prior_fail_trigger = min(3, fail_thr)

    for ev in ordered:
        if ev.outcome == "failed":
            failed_count += 1
            if ev.source_ip and ev.source_ip != "local":
                ip_win = ip_failures[ev.source_ip]
                _prune_deque(ip_win, ev.timestamp, win_sec)
                ip_win.append(ev)

                # Brute-force burst from a single IP
                if len(ip_win) >= fail_thr:
                    fid = f"brute_force_ip:{ev.source_ip}"
                    users_str = ", ".join(sorted({e.user for e in ip_win})[:4])
                    findings_by_id[fid] = {
                        "id": fid,
                        "kind": "brute_force_ip",
                        "severity": "high",
                        "source_ip": ev.source_ip,
                        "user": users_str,
                        "count": len(ip_win),
                        "first_seen": _format_ts(ip_win[0].timestamp),
                        "last_seen": _format_ts(ev.timestamp),
                        "detail_de": (
                            f"{len(ip_win)} fehlgeschlagene Logins von {ev.source_ip} "
                            f"innerhalb von {win_sec}s (Benutzer: {users_str})."
                        ),
                        "detail_en": (
                            f"{len(ip_win)} failed logins from {ev.source_ip} "
                            f"within {win_sec}s (users: {users_str})."
                        ),
                        "correlated_files": [],
                    }

                # Password spraying across multiple usernames from one IP
                distinct_users = sorted({e.user for e in ip_win})
                if len(distinct_users) >= spray_thr:
                    fid = f"password_spray:{ev.source_ip}"
                    users_str = ", ".join(distinct_users[:5])
                    findings_by_id[fid] = {
                        "id": fid,
                        "kind": "password_spray",
                        "severity": "high",
                        "source_ip": ev.source_ip,
                        "user": users_str,
                        "count": len(distinct_users),
                        "first_seen": _format_ts(ip_win[0].timestamp),
                        "last_seen": _format_ts(ev.timestamp),
                        "detail_de": (
                            f"Password-Spraying-Verdacht: {ev.source_ip} testete "
                            f"{len(distinct_users)} verschiedene Benutzer in {win_sec}s ({users_str})."
                        ),
                        "detail_en": (
                            f"Password-spraying suspicion: {ev.source_ip} targeted "
                            f"{len(distinct_users)} distinct users in {win_sec}s ({users_str})."
                        ),
                        "correlated_files": [],
                    }

            if ev.user and ev.user != "unknown":
                user_win = user_failures[ev.user]
                _prune_deque(user_win, ev.timestamp, win_sec)
                user_win.append(ev)
                if len(user_win) >= fail_thr:
                    fid = f"brute_force_user:{ev.user}"
                    ips_str = ", ".join(sorted({e.source_ip for e in user_win})[:4])
                    findings_by_id[fid] = {
                        "id": fid,
                        "kind": "brute_force_user",
                        "severity": "medium",
                        "source_ip": ips_str,
                        "user": ev.user,
                        "count": len(user_win),
                        "first_seen": _format_ts(user_win[0].timestamp),
                        "last_seen": _format_ts(ev.timestamp),
                        "detail_de": (
                            f"{len(user_win)} fehlgeschlagene Logins für Benutzer '{ev.user}' "
                            f"innerhalb von {win_sec}s (Quellen: {ips_str})."
                        ),
                        "detail_en": (
                            f"{len(user_win)} failed logins for user '{ev.user}' "
                            f"within {win_sec}s (sources: {ips_str})."
                        ),
                        "correlated_files": [],
                    }
        else:
            success_count += 1
            prior_ip = ip_failures.get(ev.source_ip)
            prior_user = user_failures.get(ev.user)
            if prior_ip is not None:
                _prune_deque(prior_ip, ev.timestamp, win_sec)
            if prior_user is not None:
                _prune_deque(prior_user, ev.timestamp, win_sec)

            recent_failures = max(
                len(prior_ip) if prior_ip is not None and ev.source_ip != "local" else 0,
                len(prior_user) if prior_user is not None else 0,
            )
            if recent_failures >= prior_fail_trigger:
                first_fail = (
                    prior_ip[0].timestamp
                    if prior_ip and ev.source_ip != "local"
                    else prior_user[0].timestamp  # type: ignore[index]
                )
                # Correlate with Watchman file-integrity alerts occurring shortly after
                correlated = [
                    msg
                    for fts, msg in parsed_file_alerts
                    if ev.timestamp - timedelta(seconds=60)
                    <= fts
                    <= ev.timestamp + timedelta(seconds=corr_win_sec)
                ]
                if correlated:
                    fid = f"correlated_file_change:{ev.source_ip}:{ev.user}"
                    unique_files = list(dict.fromkeys(correlated))[:5]
                    findings_by_id[fid] = {
                        "id": fid,
                        "kind": "correlated_file_change",
                        "severity": "critical",
                        "source_ip": ev.source_ip,
                        "user": ev.user,
                        "count": recent_failures,
                        "first_seen": _format_ts(first_fail),
                        "last_seen": _format_ts(ev.timestamp),
                        "detail_de": (
                            f"KRITISCH: Erfolgreicher Login von {ev.source_ip} ({ev.user}) nach "
                            f"{recent_failures} Fehlversuchen — zeitlich korreliert mit "
                            f"{len(unique_files)} Dateiänderungs-Alarm(en)."
                        ),
                        "detail_en": (
                            f"CRITICAL: Successful login from {ev.source_ip} ({ev.user}) after "
                            f"{recent_failures} failed attempts — correlated with "
                            f"{len(unique_files)} file-change alert(s)."
                        ),
                        "correlated_files": unique_files,
                    }
                else:
                    fid = f"success_after_failures:{ev.source_ip}:{ev.user}"
                    findings_by_id[fid] = {
                        "id": fid,
                        "kind": "success_after_failures",
                        "severity": "high",
                        "source_ip": ev.source_ip,
                        "user": ev.user,
                        "count": recent_failures,
                        "first_seen": _format_ts(first_fail),
                        "last_seen": _format_ts(ev.timestamp),
                        "detail_de": (
                            f"Erfolgreicher Login von {ev.source_ip} ({ev.user}) nach "
                            f"{recent_failures} fehlgeschlagenen Versuchen in {win_sec}s."
                        ),
                        "detail_en": (
                            f"Successful login from {ev.source_ip} ({ev.user}) after "
                            f"{recent_failures} failed attempts within {win_sec}s."
                        ),
                        "correlated_files": [],
                    }

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings = sorted(
        findings_by_id.values(),
        key=lambda f: (severity_rank[f["severity"]], -f["count"], f["id"]),
    )
    summary: dict[FindingSeverity, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "info": 0,
    }
    for f in findings:
        summary[f["severity"]] += 1

    if collection_status != "ok":
        status: AuditStatus = collection_status
    elif findings:
        status = "needs_attention"
    else:
        status = "ok"

    return {
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "platform": "macOS" if sys.platform == "darwin" else sys.platform,
        "source": source,
        "status": status,
        "read_only": True,
        "window_seconds": win_sec,
        "threshold": fail_thr,
        "events_parsed": len(ordered),
        "failed_count": failed_count,
        "success_count": success_count,
        "findings": findings,
        "summary": summary,
        "note": note,
    }


def run_auth_audit(
    *,
    log_path: Path | None = None,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    failed_threshold: int = DEFAULT_FAILED_THRESHOLD,
    spray_user_threshold: int = DEFAULT_SPRAY_USER_THRESHOLD,
    lookback_minutes: int = 60,
    recent_file_events: list[dict[str, object]] | None = None,
    correlation_window_seconds: int = DEFAULT_CORRELATION_WINDOW_SECONDS,
    platform_name: str | None = None,
) -> AnomalyReport:
    """High-level entry point combining read-only log collection and anomaly analysis."""
    events, source, col_status, note = collect_auth_events(
        log_path=log_path,
        lookback_minutes=lookback_minutes,
        platform_name=platform_name,
    )
    return analyze_auth_events(
        events,
        window_seconds=window_seconds,
        failed_threshold=failed_threshold,
        spray_user_threshold=spray_user_threshold,
        recent_file_events=recent_file_events,
        correlation_window_seconds=correlation_window_seconds,
        source=source,
        collection_status=col_status,
        note=note,
    )


def auth_audit_exit_code(report: AnomalyReport) -> int:
    """Matches Watchman exit code convention: 0=ok, 1=findings, 2=unknown/unsupported."""
    if report["status"] == "needs_attention":
        return 1
    if report["status"] in {"unknown", "unsupported"}:
        return 2
    return 0


def serialize_auth_event(event: AuthEvent) -> dict[str, str]:
    data = asdict(event)
    data["timestamp"] = _format_ts(event.timestamp)
    return data
