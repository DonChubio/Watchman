#!/usr/bin/env python3
"""
Watchman Privilege & Permission Audit (stdlib-only, cross-platform).
--------------------------------------------------------------------
Read-only audit checking for common local privilege-escalation and
overly-permissive file/directory risks without requesting elevation:

- Sensitive user dotfiles & keys (~/.ssh, ~/.gnupg, ~/.aws/credentials, etc.)
- World-writable files/directories inside watched/scanned folders
- SUID / SGID binaries inside scanned folders and user bin directories
- PATH hygiene (empty/relative entries, group/world-writable directories)
- User cronjobs (macOS/Linux) and scheduled tasks (Windows)
"""

from __future__ import annotations

import csv
import io
import os
import re
import stat
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Literal, TypedDict

FindingSeverity = Literal["critical", "high", "medium", "info"]
AuditStatus = Literal["ok", "needs_attention", "unknown"]

MAX_SCAN_ENTRIES = 10_000
IGNORE_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}

# (relative path under home, is_dir, max_disallowed_mask, severity, label)
_SENSITIVE_HOME_TARGETS: tuple[tuple[str, bool, int, FindingSeverity, str], ...] = (
    (".ssh", True, 0o077, "high", "SSH directory"),
    (".ssh/authorized_keys", False, 0o022, "critical", "SSH authorized_keys"),
    (".ssh/config", False, 0o022, "medium", "SSH config"),
    (".ssh/id_rsa", False, 0o077, "critical", "SSH private key (id_rsa)"),
    (".ssh/id_ed25519", False, 0o077, "critical", "SSH private key (id_ed25519)"),
    (".ssh/id_ecdsa", False, 0o077, "critical", "SSH private key (id_ecdsa)"),
    (".gnupg", True, 0o077, "high", "GnuPG directory"),
    (".aws/credentials", False, 0o077, "critical", "AWS credentials"),
    (".kube/config", False, 0o077, "high", "Kubernetes config"),
    (".netrc", False, 0o077, "high", ".netrc credentials"),
)

_CRON_TOKEN_RE = re.compile(r"(/\S+)")


class PermissionFinding(TypedDict):
    id: str
    category: str
    severity: FindingSeverity
    target: str
    mode: str
    detail_de: str
    detail_en: str
    recommendation_de: str
    recommendation_en: str


class PermissionReport(TypedDict):
    checked_at: str
    platform: str
    status: AuditStatus
    read_only: bool
    scanned_dirs: list[str]
    checks_run: list[str]
    findings: list[PermissionFinding]
    summary: dict[FindingSeverity, int]
    note: str


# ---------------------------------------------------------------------------
# POSIX Checks (macOS / Linux)
# ---------------------------------------------------------------------------


def _fmt_mode(mode_int: int) -> str:
    return f"{stat.S_IMODE(mode_int):04o}"


def audit_sensitive_home_files(home_dir: Path | None = None) -> list[PermissionFinding]:
    """Checks permissions on sensitive user directories, keys, and credential files."""
    if sys.platform == "win32":
        return []
    home = (home_dir if home_dir is not None else Path.home()).expanduser()
    findings: list[PermissionFinding] = []
    for rel, expect_dir, bad_mask, severity, label in _SENSITIVE_HOME_TARGETS:
        target = home / rel
        if not target.exists() or target.is_symlink():
            continue
        try:
            st = target.lstat()
        except OSError:
            continue
        if expect_dir and not stat.S_ISDIR(st.st_mode):
            continue
        if not expect_dir and not stat.S_ISREG(st.st_mode):
            continue
        perms = stat.S_IMODE(st.st_mode)
        if perms & bad_mask:
            rec_mode = "0700" if expect_dir else ("0600" if bad_mask == 0o077 else "0644")
            mode_str = _fmt_mode(st.st_mode)
            findings.append(
                {
                    "id": f"sensitive:{rel}",
                    "category": "sensitive_files",
                    "severity": severity,
                    "target": str(target),
                    "mode": mode_str,
                    "detail_de": f"{label} ({target}) hat zu offene Rechte ({mode_str}).",
                    "detail_en": f"{label} ({target}) has overly permissive mode ({mode_str}).",
                    "recommendation_de": f"Rechte einschränken: chmod {rec_mode} {target}",
                    "recommendation_en": f"Tighten permissions: chmod {rec_mode} {target}",
                }
            )
    return findings


def audit_directory_permissions(
    folders: list[Path],
    *,
    max_entries: int = MAX_SCAN_ENTRIES,
) -> tuple[list[PermissionFinding], bool]:
    """Scans folders for world-writable files/dirs and SUID/SGID binaries (POSIX)."""
    if sys.platform == "win32":
        return [], False
    findings: list[PermissionFinding] = []
    seen_targets: set[str] = set()
    scanned = 0
    truncated = False

    for folder in folders:
        root = folder.expanduser().resolve()
        if not root.exists() or not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
            entries = [(d, True) for d in dirnames] + [(f, False) for f in sorted(filenames)]
            for name, is_dir in entries:
                if scanned >= max_entries:
                    truncated = True
                    return findings, truncated
                scanned += 1
                candidate = Path(dirpath) / name
                key = str(candidate)
                if key in seen_targets:
                    continue
                try:
                    st = candidate.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                perms = stat.S_IMODE(st.st_mode)
                mode_str = _fmt_mode(st.st_mode)

                if not is_dir and stat.S_ISREG(st.st_mode):
                    if st.st_mode & stat.S_ISUID:
                        seen_targets.add(key)
                        findings.append(
                            {
                                "id": f"suid:{key}",
                                "category": "suid_sgid",
                                "severity": "high",
                                "target": key,
                                "mode": mode_str,
                                "detail_de": f"SUID-Binary gefunden: {key} ({mode_str}).",
                                "detail_en": f"SUID binary found: {key} ({mode_str}).",
                                "recommendation_de": "Prüfen, ob das SUID-Bit wirklich benötigt wird (sonst chmod u-s).",
                                "recommendation_en": "Verify the SUID bit is required (otherwise run chmod u-s).",
                            }
                        )
                        continue
                    if st.st_mode & stat.S_ISGID:
                        seen_targets.add(key)
                        findings.append(
                            {
                                "id": f"sgid:{key}",
                                "category": "suid_sgid",
                                "severity": "medium",
                                "target": key,
                                "mode": mode_str,
                                "detail_de": f"SGID-Binary gefunden: {key} ({mode_str}).",
                                "detail_en": f"SGID binary found: {key} ({mode_str}).",
                                "recommendation_de": "Prüfen, ob das SGID-Bit beabsichtigt ist (sonst chmod g-s).",
                                "recommendation_en": "Verify the SGID bit is intended (otherwise run chmod g-s).",
                            }
                        )
                        continue

                if perms & stat.S_IWOTH:
                    if is_dir and (st.st_mode & stat.S_ISVTX):
                        # Sticky world-writable directory (e.g. /tmp style) is lower risk
                        continue
                    seen_targets.add(key)
                    sev: FindingSeverity = "medium" if is_dir else "high"
                    kind_de = "Ordner" if is_dir else "Datei"
                    kind_en = "Directory" if is_dir else "File"
                    findings.append(
                        {
                            "id": f"world_writable:{key}",
                            "category": "world_writable",
                            "severity": sev,
                            "target": key,
                            "mode": mode_str,
                            "detail_de": f"Weltweit beschreibbar ({kind_de}): {key} ({mode_str}).",
                            "detail_en": f"World-writable ({kind_en}): {key} ({mode_str}).",
                            "recommendation_de": f"Schreibrecht für Andere entfernen: chmod o-w {key}",
                            "recommendation_en": f"Remove world-write bit: chmod o-w {key}",
                        }
                    )
    return findings, truncated


def audit_path_hygiene(path_env: str | None = None) -> list[PermissionFinding]:
    """Flags empty, relative, or group/world-writable directories on PATH (POSIX)."""
    if sys.platform == "win32":
        return []
    raw_path = os.environ.get("PATH", "") if path_env is None else path_env
    if not raw_path:
        return []
    findings: list[PermissionFinding] = []
    seen: set[str] = set()
    for entry in raw_path.split(os.pathsep):
        if entry == "":
            if "" not in seen:
                seen.add("")
                findings.append(
                    {
                        "id": "path:empty",
                        "category": "path_hygiene",
                        "severity": "high",
                        "target": "<empty PATH entry>",
                        "mode": "",
                        "detail_de": "Leerer Eintrag in PATH entspricht aktuellem Verzeichnis ('.').",
                        "detail_en": "Empty PATH entry resolves to the current working directory ('.').",
                        "recommendation_de": "Leere '::'-Segmente aus PATH entfernen.",
                        "recommendation_en": "Remove empty '::' segments from PATH.",
                    }
                )
            continue
        if entry in seen:
            continue
        seen.add(entry)
        p = Path(entry)
        if not p.is_absolute():
            findings.append(
                {
                    "id": f"path_rel:{entry}",
                    "category": "path_hygiene",
                    "severity": "high",
                    "target": entry,
                    "mode": "",
                    "detail_de": f"Relativer Pfad in PATH: '{entry}'.",
                    "detail_en": f"Relative directory in PATH: '{entry}'.",
                    "recommendation_de": "Nur absolute, vertrauenswürdige Pfade in PATH aufnehmen.",
                    "recommendation_en": "Keep only absolute, trusted directories in PATH.",
                }
            )
            continue
        if not p.exists() or not p.is_dir():
            continue
        try:
            st = p.lstat()
        except OSError:
            continue
        perms = stat.S_IMODE(st.st_mode)
        if (perms & stat.S_IWOTH) and not (st.st_mode & stat.S_ISVTX):
            mode_str = _fmt_mode(st.st_mode)
            findings.append(
                {
                    "id": f"path_writable:{entry}",
                    "category": "path_hygiene",
                    "severity": "high",
                    "target": entry,
                    "mode": mode_str,
                    "detail_de": f"PATH-Verzeichnis ist weltweit beschreibbar: {entry} ({mode_str}).",
                    "detail_en": f"PATH directory is world-writable: {entry} ({mode_str}).",
                    "recommendation_de": f"Schreibrecht entfernen: chmod o-w {entry}",
                    "recommendation_en": f"Remove world-write permission: chmod o-w {entry}",
                }
            )
    return findings


def audit_cron_scripts(crontab_output: str | None = None) -> tuple[list[PermissionFinding], str]:
    """Inspects referenced absolute script paths in user crontab for weak write permissions."""
    if sys.platform == "win32":
        return [], ""
    if crontab_output is None:
        try:
            proc = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            return [], f"crontab unavailable: {error}"
        if proc.returncode != 0:
            # No crontab for current user is normal (not an error finding)
            return [], ""
        text = proc.stdout
    else:
        text = crontab_output

    findings: list[PermissionFinding] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for match in _CRON_TOKEN_RE.findall(line):
            cleaned = match.rstrip(";,")
            if cleaned in seen:
                continue
            seen.add(cleaned)
            target = Path(cleaned)
            if not target.exists() or target.is_symlink() or not target.is_file():
                continue
            try:
                st = target.lstat()
            except OSError:
                continue
            perms = stat.S_IMODE(st.st_mode)
            if perms & (stat.S_IWGRP | stat.S_IWOTH):
                sev: FindingSeverity = "critical" if (perms & stat.S_IWOTH) else "high"
                mode_str = _fmt_mode(st.st_mode)
                findings.append(
                    {
                        "id": f"cron_writable:{cleaned}",
                        "category": "scheduled_tasks",
                        "severity": sev,
                        "target": cleaned,
                        "mode": mode_str,
                        "detail_de": f"Cronjob-Skript ist gruppen-/weltweit beschreibbar: {cleaned} ({mode_str}).",
                        "detail_en": f"Cronjob script is group/world-writable: {cleaned} ({mode_str}).",
                        "recommendation_de": f"Zugriff einschränken: chmod go-w {cleaned}",
                        "recommendation_en": f"Restrict write access: chmod go-w {cleaned}",
                    }
                )
    return findings, ""


# ---------------------------------------------------------------------------
# Windows Scheduled Tasks Check (read-only)
# ---------------------------------------------------------------------------


def audit_windows_scheduled_tasks(raw_csv: str | None = None) -> tuple[list[PermissionFinding], str]:
    """Inventories Windows scheduled tasks pointing into writable user/temp paths."""
    if raw_csv is None:
        if sys.platform != "win32":
            return [], ""
        try:
            proc = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV", "/v"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            return [], f"schtasks unavailable: {error}"
        if proc.returncode != 0:
            return [], f"schtasks failed (exit {proc.returncode})"
        text = proc.stdout
    else:
        text = raw_csv

    findings: list[PermissionFinding] = []
    seen: set[str] = set()
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        task_name = (row.get("TaskName") or "").strip()
        action = (row.get("Task To Run") or "").strip()
        if not task_name or not action or task_name in seen:
            continue
        low = action.lower()
        if any(marker in low for marker in ("\\temp\\", "\\downloads\\", "\\public\\")):
            seen.add(task_name)
            findings.append(
                {
                    "id": f"schtask_temp:{task_name}",
                    "category": "scheduled_tasks",
                    "severity": "high",
                    "target": task_name,
                    "mode": "",
                    "detail_de": f"Geplante Aufgabe '{task_name}' startet aus Temp/Downloads/Public: {action}",
                    "detail_en": f"Scheduled task '{task_name}' executes from Temp/Downloads/Public: {action}",
                    "recommendation_de": "Aufgabe prüfen und ggf. deaktivieren oder in geschützten Ordner verschieben.",
                    "recommendation_en": "Review task and disable or move executable to a protected folder.",
                }
            )
    return findings, ""


# ---------------------------------------------------------------------------
# High-Level Audit Entry Point
# ---------------------------------------------------------------------------


def run_permission_audit(
    folders: list[Path],
    *,
    home_dir: Path | None = None,
    path_env: str | None = None,
    crontab_output: str | None = None,
    windows_csv: str | None = None,
    platform_name: str | None = None,
) -> PermissionReport:
    """Runs read-only privilege & permission checks suited to the host OS."""
    plat = platform_name if platform_name is not None else sys.platform
    findings: list[PermissionFinding] = []
    checks_run: list[str] = []
    notes: list[str] = []

    if plat == "win32":
        checks_run.append("windows_scheduled_tasks")
        win_findings, win_note = audit_windows_scheduled_tasks(raw_csv=windows_csv)
        findings.extend(win_findings)
        if win_note:
            notes.append(win_note)
        notes.append("POSIX mode-bit checks (SSH/SUID/PATH) are skipped on Windows.")
    else:
        checks_run.extend(["sensitive_home_files", "directory_permissions", "path_hygiene", "cron_scripts"])
        findings.extend(audit_sensitive_home_files(home_dir=home_dir))
        dir_findings, truncated = audit_directory_permissions(folders)
        findings.extend(dir_findings)
        if truncated:
            notes.append(f"Directory scan capped at {MAX_SCAN_ENTRIES} entries.")
        findings.extend(audit_path_hygiene(path_env=path_env))
        cron_findings, cron_note = audit_cron_scripts(crontab_output=crontab_output)
        findings.extend(cron_findings)
        if cron_note:
            notes.append(cron_note)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings.sort(key=lambda f: (sev_rank[f["severity"]], f["category"], f["target"]))

    summary: dict[FindingSeverity, int] = {"critical": 0, "high": 0, "medium": 0, "info": 0}
    for f in findings:
        summary[f["severity"]] += 1

    status: AuditStatus = "needs_attention" if findings else "ok"
    return {
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "platform": "macOS" if plat == "darwin" else plat,
        "status": status,
        "read_only": True,
        "scanned_dirs": [str(p.expanduser().resolve()) for p in folders],
        "checks_run": checks_run,
        "findings": findings,
        "summary": summary,
        "note": " ".join(notes),
    }


def permission_audit_exit_code(report: PermissionReport) -> int:
    if report["status"] == "needs_attention":
        return 1
    if report["status"] == "unknown":
        return 2
    return 0
