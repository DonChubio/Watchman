#!/usr/bin/env python3
"""
Watchman Incident-Triage Collector (stdlib-only, cross-platform).
-----------------------------------------------------------------
Collects a fast, read-only local forensic snapshot (host info, running
processes, network connections / listening sockets, recent logins, and
Watchman alerts from `watchman.db`) without requesting elevation.

Outputs JSON or Markdown with a SHA-256 digest for tamper-evidence.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, TypedDict

TriageFormat = Literal["json", "md"]
MAX_SECTION_LINES = 200


class TriageSection(TypedDict):
    source: str
    status: Literal["ok", "partial", "unavailable"]
    entries: list[str]
    truncated: bool
    note: str


class TriageBundle(TypedDict):
    collected_at: str
    collected_at_utc: str
    read_only: bool
    host: dict[str, str]
    processes: TriageSection
    network_connections: TriageSection
    recent_logins: TriageSection
    watchman_alerts: list[dict[str, object]]
    redacted: bool


def _run_readonly(cmd: list[str], *, timeout: int = 12, max_lines: int = MAX_SECTION_LINES) -> TriageSection:
    source = " ".join(cmd)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        return {
            "source": source,
            "status": "unavailable",
            "entries": [],
            "truncated": False,
            "note": str(error),
        }
    lines = [line.rstrip() for line in (proc.stdout or "").splitlines() if line.strip()]
    truncated = len(lines) > max_lines
    note = ""
    if proc.returncode != 0 and not lines:
        err = (proc.stderr or "").strip().splitlines()
        return {
            "source": source,
            "status": "unavailable",
            "entries": [],
            "truncated": False,
            "note": err[0] if err else f"exit code {proc.returncode}",
        }
    if proc.returncode != 0:
        err = (proc.stderr or "").strip().splitlines()
        note = err[0] if err else f"partial output (exit {proc.returncode})"
        status: Literal["ok", "partial", "unavailable"] = "partial"
    else:
        status = "ok"
    return {
        "source": source,
        "status": status,
        "entries": lines[:max_lines],
        "truncated": truncated,
        "note": note,
    }


def _collect_host_info(platform_name: str) -> dict[str, str]:
    try:
        user = getpass.getuser()
    except Exception:
        user = "unknown"
    return {
        "hostname": platform.node(),
        "platform": "macOS" if platform_name == "darwin" else platform_name,
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "user": user,
    }


def _collect_processes(platform_name: str) -> TriageSection:
    if platform_name == "win32":
        return _run_readonly(["tasklist", "/FO", "CSV", "/NH"])
    return _run_readonly(["ps", "-axo", "pid,ppid,user,pcpu,pmem,lstart,command"])


def _collect_network_connections(platform_name: str) -> TriageSection:
    if platform_name == "win32":
        return _run_readonly(["netstat", "-ano"])
    if platform_name == "darwin":
        section = _run_readonly(["lsof", "-nP", "-i"])
        if section["status"] != "unavailable":
            return section
        return _run_readonly(["netstat", "-an", "-f", "inet"])
    # Linux
    section = _run_readonly(["ss", "-tunap"])
    if section["status"] != "unavailable":
        return section
    return _run_readonly(["netstat", "-tulpen"])


def _collect_recent_logins(platform_name: str) -> TriageSection:
    if platform_name == "win32":
        return _run_readonly(["query", "user"], max_lines=50)
    return _run_readonly(["last", "-n", "20"], max_lines=50)


def collect_triage_bundle(
    *,
    watchman_alerts: list[dict[str, object]] | None = None,
    redact: bool = False,
    platform_name: str | None = None,
) -> TriageBundle:
    """Builds a read-only forensic triage bundle suited to the host OS."""
    plat = platform_name if platform_name is not None else sys.platform
    alerts: list[dict[str, object]] = []
    for ev in watchman_alerts or []:
        item = dict(ev)
        if redact and "message" in item:
            item["message"] = "[REDACTED]"
        alerts.append(item)

    return {
        "collected_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "collected_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "read_only": True,
        "host": _collect_host_info(plat),
        "processes": _collect_processes(plat),
        "network_connections": _collect_network_connections(plat),
        "recent_logins": _collect_recent_logins(plat),
        "watchman_alerts": alerts,
        "redacted": redact,
    }


def render_triage_markdown(bundle: TriageBundle) -> str:
    """Renders a triage bundle into a clean Markdown report."""
    lines: list[str] = [
        "# Watchman Incident Triage Snapshot",
        "",
        f"- **Collected (local):** {bundle['collected_at']}",
        f"- **Collected (UTC):** {bundle['collected_at_utc']}",
        f"- **Host:** `{bundle['host'].get('hostname', '')}` ({bundle['host'].get('platform', '')} / {bundle['host'].get('machine', '')})",
        f"- **User:** `{bundle['host'].get('user', '')}`",
        f"- **Redacted:** {'yes' if bundle['redacted'] else 'no'}",
        "",
    ]

    def _append_section(title: str, sec: TriageSection) -> None:
        lines.append(f"## {title}")
        lines.append(f"- Source: `{sec['source']}` · Status: `{sec['status']}`" + (" (truncated)" if sec["truncated"] else ""))
        if sec["note"]:
            lines.append(f"- Note: {sec['note']}")
        lines.append("")
        if sec["entries"]:
            lines.append("```text")
            lines.extend(sec["entries"])
            lines.append("```")
        else:
            lines.append("_No entries captured._")
        lines.append("")

    _append_section("Running Processes", bundle["processes"])
    _append_section("Network Connections & Sockets", bundle["network_connections"])
    _append_section("Recent Logins", bundle["recent_logins"])

    lines.append("## Recent Watchman Alerts")
    if bundle["watchman_alerts"]:
        for alert in bundle["watchman_alerts"]:
            lines.append(
                f"- `{alert.get('timestamp', '')}` [{str(alert.get('level', '')).upper()}] "
                f"({alert.get('kind', '')}) {alert.get('message', '')}"
            )
    else:
        lines.append("_No active Watchman alerts recorded._")
    lines.append("")
    return "\n".join(lines)


def write_triage_bundle(
    bundle: TriageBundle,
    out_path: Path,
    fmt: TriageFormat = "json",
) -> tuple[Path, str]:
    """Writes the triage bundle to disk and returns (path, sha256_hex)."""
    target = out_path.expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "md":
        content = render_triage_markdown(bundle)
    else:
        content = json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
    raw = content.encode("utf-8")
    target.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    return target, digest
