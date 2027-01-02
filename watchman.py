#!/usr/bin/env python3
"""
Watchman: Interaktiver Heimnetz- & Dateiänderungs-Wächter
------------------------------------------------------------
Kombiniert zwei praktische Sicherheits-Checks mit dynamischen Terminal-Menüs
(jeder Menüpunkt öffnet einen eigenen, aufgeräumten Bildschirm – ohne Extra-Installationen):

1. Heimnetz-Geräte-Check  -> Zeigt bekannte & NEUE Geräte im WLAN/LAN (ARP-Tabelle).
2. Dateiänderungs-Tracker -> Prüft SHA-256-Fingerabdrücke geänderter/neuer/gelöschter Dateien.
3. Live-Überwachung       -> Läuft auf Wunsch dauerhaft in einem festen Intervall weiter.

Wichtig: Nur in deinem eigenen Netzwerk und für eigene Ordner nutzen.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import csv
import difflib
import fnmatch
import hashlib
import io
import ipaddress
import json
import os
import plistlib
import random
import re
import select
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Literal, TypedDict

import anomaly_detector
import dependency_auditor
import incident_triage
import permission_audit
import threat_intel

try:
    import termios
    import tty
except ImportError:  # Windows-Fallback
    termios = None
    tty = None

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:
    FileSystemEventHandler = None
    Observer = None

BASE_DIR = Path(__file__).resolve().parent
DB_FILE = BASE_DIR / "watchman.db"
DEVICES_FILE = BASE_DIR / "known_devices.json"
BASELINE_FILE = BASE_DIR / "file_baseline.json"
EVENTS_FILE = BASE_DIR / "watchman_events.jsonl"
INTEGRITY_FILE = BASE_DIR / "watchman_integrity.json"

IGNORE_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
IGNORE_FILES = {
    ".DS_Store",
    DB_FILE.name,
    f"{DB_FILE.name}-wal",
    f"{DB_FILE.name}-shm",
    f"{DB_FILE.name}-journal",
    DEVICES_FILE.name,
    BASELINE_FILE.name,
    EVENTS_FILE.name,
    INTEGRITY_FILE.name,
}
MAX_FILES = 1_000_000
MAX_TEXT_SNAPSHOT_BYTES = 16_384
MAX_TEXT_DIFF_LINES = 12
MAX_EVENTS = 500
MAX_NETWORK_SCANS = 5_000
MAX_PING_SWEEP_HOSTS = 254
MAX_PROTECTED_FOLDER_ENTRIES = 10_000
MAX_STARTUP_ITEMS = 2_000
LIVE_FILE_CHECK_INTERVAL = 2
EVENT_WATCH_FALLBACK_INTERVAL = 60
FILE_LIST_SKIP_THRESHOLD = 10


SecurityStatus = Literal["ok", "needs_attention", "unknown", "unsupported"]


class SecurityCheck(TypedDict):
    id: str
    label: str
    status: SecurityStatus
    detail: str
    recommendation: str


class SecurityAuditReport(TypedDict):
    checked_at: str
    platform: str
    read_only: bool
    checks: list[SecurityCheck]
    summary: dict[SecurityStatus, int]


# Merkt sich, welche DB-Datei bereits initialisiert wurde
_INITIALIZED_DBS: set[Path] = set()

# Aktive Alarm-Schlüssel pro Sitzung (verhindert Log-Spam bei unbestätigten Alarmen)
_ACTIVE_EVENT_KEYS: set[str] = set()

# Sprache (de / en)
_LANG = "de"
_NOTIFICATIONS_ENABLED = False
_BASELINE_INTEGRITY_COMPROMISED = False
_BASELINE_INTEGRITY_WARNING = ""


if FileSystemEventHandler is not None:
    class _FileChangeHandler(FileSystemEventHandler):
        def __init__(self, changed: threading.Event) -> None:
            self.changed = changed

        def on_any_event(self, event: object) -> None:
            if getattr(event, "is_directory", True) or getattr(
                event, "event_type", ""
            ) not in ("created", "modified", "deleted", "moved"):
                return
            paths = [getattr(event, "src_path", None), getattr(event, "dest_path", None)]
            relevant_paths = [path for path in paths if isinstance(path, str)]
            if relevant_paths and all(Path(path).name in IGNORE_FILES for path in relevant_paths):
                return
            self.changed.set()
else:
    _FileChangeHandler = None


def start_file_observer(watch_dirs: list[object], changed: threading.Event):
    if Observer is None or _FileChangeHandler is None:
        return None
    observer = Observer()
    handler = _FileChangeHandler(changed)
    scheduled = 0
    for raw_dir in watch_dirs:
        folder = Path(str(raw_dir)).expanduser()
        if not folder.is_dir():
            continue
        try:
            observer.schedule(handler, str(folder.resolve()), recursive=True)
        except OSError as error:
            print(
                style(
                    tr(
                        f"  Ereignisüberwachung für {folder} nicht verfügbar ({error}); Fallback-Scan bleibt aktiv.",
                        f"  Event monitoring unavailable for {folder} ({error}); fallback scan remains active.",
                    ),
                    GOLD,
                )
            )
            continue
        scheduled += 1
    if not scheduled:
        return None
    observer.start()
    return observer


def set_language(lang: str) -> None:
    global _LANG
    _LANG = "en" if str(lang).lower().startswith("en") else "de"


def set_notifications_enabled(enabled: bool) -> None:
    global _NOTIFICATIONS_ENABLED
    _NOTIFICATIONS_ENABLED = bool(enabled)


def tr(de: str, en: str) -> str:
    return en if _LANG == "en" else de


def send_notification(title: str, message: str) -> bool:
    """Sendet eine native macOS-Systemmitteilung (ohne externe Pakete) oder Terminal-Ton."""
    if not _NOTIFICATIONS_ENABLED:
        return False
    if sys.platform == "darwin":
        safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
        safe_msg = message.replace("\\", "\\\\").replace('"', '\\"')
        script = f'display notification "{safe_msg}" with title "{safe_title}"'
        try:
            subprocess.run(
                ["osascript", "-e", script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
            return True
        except (OSError, subprocess.SubprocessError):
            pass
    if sys.stdout.isatty():
        sys.stdout.write("\a")
        sys.stdout.flush()
    return False

# Farben & Terminal-Steuerung (nur in echten Terminals und ohne NO_COLOR)
USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[38;5;45m"
BLUE = "\033[38;5;39m"
GREEN = "\033[38;5;42m"
GOLD = "\033[38;5;220m"
RED = "\033[1;38;5;196m"
ORANGE = "\033[1;38;5;208m"

BANNER_LINES = (
    "██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗███╗   ███╗ █████╗ ███╗   ██╗",
    "██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║████╗ ████║██╔══██╗████╗  ██║",
    "██║ █╗ ██║███████║   ██║   ██║     ███████║██╔████╔██║███████║██╔██╗ ██║",
    "██║███╗██║██╔══██║   ██║   ██║     ██╔══██║██║╚██╔╝██║██╔══██║██║╚██╗██║",
    "╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║██║ ╚═╝ ██║██║  ██║██║ ╚████║",
    " ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝",
)

# 256-Farben-Feuerpalette: Dunkelrot -> Rot -> Orange -> Gelb -> Weißglut
FIRE_PALETTE = (52, 88, 124, 160, 196, 202, 208, 214, 220, 226, 229, 231)
FIRE_GLYPHS = (" ", "░", "▒", "▓", "█")


def style(text: str, code: str) -> str:
    return f"{code}{text}{RESET}" if USE_COLOR and code else text


def clear_screen() -> None:
    """Öffnet einen frischen Bildschirm im Terminal."""
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def enter_alt_screen() -> None:
    """Wechselt in einen eigenen Vollbild-Puffer (lässt den alten Verlauf unberührt)."""
    if sys.stdout.isatty():
        sys.stdout.write("\033[?1049h\033[2J\033[H")
        sys.stdout.flush()


def exit_alt_screen() -> None:
    """Kehrt beim Beenden sauber zur normalen Terminal-Ansicht zurück."""
    if sys.stdout.isatty():
        sys.stdout.write("\033[?25h\033[?1049l")
        sys.stdout.flush()


def _step_fire_grid(heat: list[list[int]], flame_intensity: float) -> None:
    """Propagiert die Hitze wie bei einem klassischen DOOM-Feuereffekt nach oben."""
    rows = len(heat)
    cols = len(heat[0])
    max_heat = len(FIRE_PALETTE) - 1

    # Glutquelle am unteren Rand dynamisch befeuern
    bottom = heat[-1]
    for c in range(cols):
        if flame_intensity <= 0.0:
            bottom[c] = max(0, bottom[c] - random.randint(1, 3))
        else:
            target = int(max_heat * flame_intensity)
            bottom[c] = max(0, min(max_heat, target - random.randint(0, 2)))

    # Hitze mit leichtem Flackern und Abkühlung nach oben ziehen
    for r in range(rows - 1):
        for c in range(cols):
            src_c = min(cols - 1, max(0, c + random.randint(-1, 1)))
            cooling = random.choice((0, 1, 1, 2, 2))
            heat[r][c] = max(0, heat[r + 1][src_c] - cooling)


def _fire_ansi(heat_value: int) -> str:
    idx = max(0, min(len(FIRE_PALETTE) - 1, heat_value))
    return f"\033[1;38;5;{FIRE_PALETTE[idx]}m"


def _render_banner_frame(heat: list[list[int]], progress: float, status_text: str) -> str:
    """Rendert einen Frame des WATCHMAN-Banners mit Feuer-/Flammeneffekt."""
    banner_height = len(BANNER_LINES)
    total_rows = len(heat)
    flame_top_rows = total_rows - banner_height
    width = len(heat[0])
    max_heat = len(FIRE_PALETTE) - 1
    rows: list[str] = [""]

    for r in range(total_rows):
        heat_row = heat[r]
        if r < flame_top_rows:
            # Züngelnde Flammen oberhalb des Schriftzugs
            chars: list[str] = []
            for c in range(width):
                h = heat_row[c]
                if h <= 1:
                    chars.append(" ")
                elif not USE_COLOR:
                    g_idx = min(len(FIRE_GLYPHS) - 1, int((h / max_heat) * len(FIRE_GLYPHS)))
                    chars.append(FIRE_GLYPHS[g_idx])
                else:
                    g_idx = min(len(FIRE_GLYPHS) - 1, 1 + int((h / max_heat) * (len(FIRE_GLYPHS) - 2)))
                    chars.append(f"{_fire_ansi(h)}{FIRE_GLYPHS[g_idx]}")
            rows.append("  " + "".join(chars) + (RESET if USE_COLOR else ""))
        else:
            # WATCHMAN-Buchstaben von unten nach oben mit Glutverlauf durchfärben
            text_idx = r - flame_top_rows
            line = BANNER_LINES[text_idx].ljust(width)
            chars = []
            for c, ch in enumerate(line):
                h = heat_row[c]
                if ch == " ":
                    # Zwischen den Buchstaben nur vereinzelte Funken zulassen
                    if h >= 10 and USE_COLOR and random.random() < 0.25:
                        chars.append(f"{_fire_ansi(h - 4)}·")
                    else:
                        chars.append(" ")
                elif not USE_COLOR:
                    chars.append(ch)
                else:
                    # Buchstaben bleiben immer gut lesbar (mindestens tiefrot/orange)
                    boost = int((text_idx / max(1, banner_height - 1)) * 5)
                    letter_heat = max(3, min(max_heat, h + boost))
                    chars.append(f"{_fire_ansi(letter_heat)}{ch}")
            rows.append("  " + "".join(chars) + (RESET if USE_COLOR else ""))

    bar_width = 36
    filled = max(0, min(bar_width, int(round(bar_width * progress))))
    bar = style("━" * filled, "\033[1;38;5;208m") + style("─" * (bar_width - filled), DIM)
    subtitle = style(
        tr("HEIMNETZ- & DATEIÄNDERUNGS-WÄCHTER", "HOME NETWORK & FILE INTEGRITY WATCHER"),
        "\033[1;38;5;220m",
    )
    rows.append("")
    rows.append(f"  {subtitle}")
    rows.append(f"  {bar}  {status_text}")
    return "\n".join(rows) + "\n"


def play_animated_banner() -> None:
    """Spielt beim Start im Terminal ein animiertes WATCHMAN-Feuer-Banner ab."""
    if not sys.stdout.isatty():
        return
    width = max(len(line) for line in BANNER_LINES)
    flame_top_rows = 4
    total_rows = flame_top_rows + len(BANNER_LINES)
    heat = [[0] * width for _ in range(total_rows)]

    sys.stdout.write("\033[?25l\033[2J\033[H")
    sys.stdout.flush()
    try:
        frames = 42
        for frame_idx in range(frames):
            progress = (frame_idx + 1) / frames
            if frame_idx < 8:
                # Flammen entfachen schnell von unten
                intensity = 0.45 + 0.55 * (frame_idx / 8)
                status = style(tr("Entfache Wächter...", "Igniting watcher..."), DIM)
            elif frame_idx < frames - 8:
                # Volles Feuer
                intensity = 1.0
                status = style(tr("Prüfe Umgebung...", "Checking environment..."), DIM)
            else:
                # Kurz vor dem Menü sanft abglimmen
                cool_step = (frame_idx - (frames - 8)) / 8
                intensity = max(0.35, 1.0 - 0.55 * cool_step)
                status = f"{style('●', GREEN)} {style(tr('System bereit', 'System ready'), GREEN)}"

            _step_fire_grid(heat, intensity)
            frame = _render_banner_frame(heat, progress, status)
            sys.stdout.write("\033[H" + frame)
            sys.stdout.flush()
            time.sleep(0.055)

        time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()


def draw_header(screen_title: str, subtitle: str = "") -> None:
    """Zeichnet den einheitlichen oberen Balken jedes Bildschirms."""
    print(style("╔══════════════════════════════════════════════════════════╗", CYAN))
    label = f"  WATCHMAN  ·  {screen_title}"
    pad = max(0, 58 - len(label))
    print(f"{style('║', CYAN)}{style(label, BOLD + CYAN)}{' ' * pad}{style('║', CYAN)}")
    if subtitle:
        sub = f"  {subtitle[:54]}"
        sub_pad = max(0, 58 - len(sub))
        print(f"{style('║', CYAN)}{style(sub, DIM)}{' ' * sub_pad}{style('║', CYAN)}")
    print(style("╚══════════════════════════════════════════════════════════╝", CYAN))
    print()


def wait_for_enter(prompt: str | None = None) -> None:
    text = prompt if prompt is not None else tr("Enter drücken für das Hauptmenü...", "Press Enter for main menu...")
    try:
        input(style(f"\n  ╰─▸ {text}", DIM))
    except (EOFError, KeyboardInterrupt):
        print()


def load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError) as error:
        print(
            style(
                tr(
                    f"  Hinweis: Konnte {path.name} nicht lesen ({error}) – starte frisch.",
                    f"  Note: Could not read {path.name} ({error}) – starting fresh.",
                ),
                GOLD,
            )
        )
        return default


def save_json(path: Path, data) -> None:
    tmp_path = path.with_suffix(f"{path.suffix}.tmp")
    try:
        with tmp_path.open("w", encoding="utf-8") as file:
            json.dump(data, file, indent=2, ensure_ascii=False)
        os.replace(tmp_path, path)
    except OSError:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _open_db() -> sqlite3.Connection:
    """Öffnet die lokale SQLite-Datenbank (WAL-Modus) und legt das Schema bei Bedarf an."""
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_FILE), timeout=10.0)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        if DB_FILE not in _INITIALIZED_DBS:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT NOT NULL DEFAULT '',
                    hostname TEXT NOT NULL DEFAULT '',
                    alias TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS baseline_folders (
                    folder TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS file_baselines (
                    folder TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL DEFAULT -1,
                    mtime_ns INTEGER NOT NULL DEFAULT -1,
                    text_snapshot TEXT,
                    PRIMARY KEY (folder, rel_path)
                );
                CREATE TABLE IF NOT EXISTS file_scan_status (
                    folder TEXT PRIMARY KEY,
                    last_attempt_at TEXT NOT NULL,
                    last_success_at TEXT,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    unreadable INTEGER NOT NULL DEFAULT 0,
                    limit_reached INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message TEXT NOT NULL,
                    event_key TEXT,
                    active INTEGER NOT NULL DEFAULT 0,
                    acknowledged_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_events_kind_level ON events (kind, level, id);
                CREATE TABLE IF NOT EXISTS network_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    target TEXT NOT NULL,
                    selection TEXT NOT NULL,
                    sweep_status TEXT NOT NULL,
                    active_devices INTEGER NOT NULL,
                    new_devices INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_network_scans_id ON network_scans (id);
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS threat_intel_cache (
                    indicator_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    score INTEGER NOT NULL DEFAULT 0,
                    provider TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '',
                    checked_at INTEGER NOT NULL,
                    PRIMARY KEY (indicator_type, value)
                );
                """
            )
            baseline_columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(file_baselines)").fetchall()
            }
            if "text_snapshot" not in baseline_columns:
                conn.execute("ALTER TABLE file_baselines ADD COLUMN text_snapshot TEXT")
            event_columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(events)").fetchall()
            }
            if "event_key" not in event_columns:
                conn.execute("ALTER TABLE events ADD COLUMN event_key TEXT")
            if "active" not in event_columns:
                conn.execute("ALTER TABLE events ADD COLUMN active INTEGER NOT NULL DEFAULT 0")
            if "acknowledged_at" not in event_columns:
                conn.execute("ALTER TABLE events ADD COLUMN acknowledged_at TEXT")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_event_key_active ON events (event_key, active, id)"
            )
            _migrate_legacy_json(conn)
            _INITIALIZED_DBS.add(DB_FILE)
    except Exception:
        conn.close()
        raise
    return conn


@contextlib.contextmanager
def _db_session():
    conn = _open_db()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _migrate_legacy_json(conn: sqlite3.Connection) -> None:
    """Übernimmt vorhandene JSON/JSONL-Altdateien einmalig in leere SQLite-Tabellen."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # 1. Geräte
    if DEVICES_FILE.exists() and conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0:
        legacy_devices = load_json(DEVICES_FILE, {})
        if isinstance(legacy_devices, dict):
            rows = []
            for mac, info in legacy_devices.items():
                if isinstance(info, dict):
                    rows.append((
                        str(mac),
                        str(info.get("ip", "")),
                        str(info.get("hostname", "")),
                        str(info.get("alias", "")),
                    ))
            if rows:
                conn.executemany(
                    "INSERT OR REPLACE INTO devices (mac, ip, hostname, alias) VALUES (?, ?, ?, ?)",
                    rows,
                )
    # 2. Datei-Baselines
    if BASELINE_FILE.exists() and conn.execute("SELECT COUNT(*) FROM baseline_folders").fetchone()[0] == 0:
        legacy_base = load_json(BASELINE_FILE, {})
        if isinstance(legacy_base, dict):
            for folder_key, entries in legacy_base.items():
                if not isinstance(entries, dict):
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO baseline_folders (folder, updated_at) VALUES (?, ?)",
                    (str(folder_key), now),
                )
                file_rows = []
                for rel_path, val in entries.items():
                    norm = _normalize_baseline_entry(val)
                    if norm is not None:
                        file_rows.append((
                            str(folder_key),
                            str(rel_path),
                            str(norm["sha256"]),
                            int(norm["size"]),
                            int(norm["mtime_ns"]),
                        ))
                if file_rows:
                    conn.executemany(
                        "INSERT OR REPLACE INTO file_baselines (folder, rel_path, sha256, size, mtime_ns) VALUES (?, ?, ?, ?, ?)",
                        file_rows,
                    )
    # 3. Ereignis-Log
    if EVENTS_FILE.exists() and conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0:
        event_rows = []
        try:
            with EVENTS_FILE.open("r", encoding="utf-8") as file:
                for line in file:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                        if isinstance(item, dict):
                            event_rows.append((
                                str(item.get("timestamp", now)),
                                str(item.get("kind", "system")),
                                str(item.get("level", "info")),
                                str(item.get("message", "")),
                            ))
                    except json.JSONDecodeError:
                        continue
        except OSError:
            event_rows = []
        if event_rows:
            conn.executemany(
                "INSERT INTO events (timestamp, kind, level, message) VALUES (?, ?, ?, ?)",
                event_rows[-MAX_EVENTS:],
            )
    conn.commit()


def load_devices() -> dict[str, dict[str, str]]:
    with _db_session() as conn:
        rows = conn.execute("SELECT mac, ip, hostname, alias FROM devices").fetchall()
    result: dict[str, dict[str, str]] = {}
    for row in rows:
        entry: dict[str, str] = {"ip": row["ip"], "hostname": row["hostname"]}
        if row["alias"]:
            entry["alias"] = row["alias"]
        result[row["mac"]] = entry
    return result


def save_devices(devices: dict[str, dict[str, str]]) -> None:
    with _db_session() as conn:
        conn.execute("DELETE FROM devices")
        rows = [
            (mac, str(info.get("ip", "")), str(info.get("hostname", "")), str(info.get("alias", "")))
            for mac, info in devices.items()
        ]
        if rows:
            conn.executemany(
                "INSERT OR REPLACE INTO devices (mac, ip, hostname, alias) VALUES (?, ?, ?, ?)",
                rows,
            )


def preview_baseline_reset(
    watch_dirs: list[Path],
    include_network: bool = True,
    include_files: bool = True,
) -> dict[str, object]:
    preview: dict[str, object] = {}
    if include_network:
        known = load_devices()
        current = read_arp_table()
        preview["network"] = {
            "known_devices": len(known),
            "visible_devices": len(current),
            "new_devices": [
                f"{current[mac]['ip']} {mac}" for mac in sorted(current.keys() - known.keys())
            ],
            "changed_ips": [
                f"{mac}: {known[mac]['ip']} -> {current[mac]['ip']}"
                for mac in sorted(current.keys() & known.keys())
                if known[mac].get("ip") != current[mac]["ip"]
            ],
        }
    if include_files:
        folders = []
        for folder in watch_dirs:
            baseline = load_folder_baseline(str(folder.resolve()))
            folders.append(
                {
                    "folder": str(folder),
                    "previous_files": len(baseline) if baseline is not None else None,
                }
            )
        preview["files"] = folders
    return preview


def print_baseline_reset_preview(preview: dict[str, object]) -> None:
    print(style(tr("VORSCHAU: VERGLEICHSSTÄNDE", "PREVIEW: BASELINES"), CYAN))
    network = preview.get("network")
    if isinstance(network, dict):
        print(
            tr(
                f"  Netzwerk: {network['known_devices']} bekannte Geräte; "
                f"{network['visible_devices']} aktuell sichtbar.",
                f"  Network: {network['known_devices']} known devices; "
                f"{network['visible_devices']} currently visible.",
            )
        )
        for label, key in (
            (tr("Neue Geräte", "New devices"), "new_devices"),
            (tr("Geänderte IPs", "Changed IPs"), "changed_ips"),
        ):
            entries = network[key]
            if entries:
                print(f"    {label}: {', '.join(entries[:8])}")
                if len(entries) > 8:
                    print(tr(f"    … und {len(entries) - 8} weitere", f"    … and {len(entries) - 8} more"))
    folders = preview.get("files")
    if isinstance(folders, list):
        for entry in folders:
            count = entry["previous_files"]
            previous = tr("keine vorhandene Baseline", "no existing baseline") if count is None else tr(
                f"{count} Dateien bisher", f"{count} files currently"
            )
            print(f"  {tr('Dateien', 'Files')}: {entry['folder']} ({previous})")


def confirm_baseline_reset(preview: dict[str, object]) -> bool:
    print_baseline_reset_preview(preview)
    try:
        answer = input(
            style(
                tr(
                    "\n  ╰─▸ Vergleichsstände mit dem aktuellen Zustand ersetzen? (j/N): ",
                    "\n  ╰─▸ Replace baselines with the current state? (y/N): ",
                ),
                GOLD,
            )
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("j", "y")


def upsert_device(mac: str, ip: str, hostname: str, alias: str = "") -> None:
    with _db_session() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO devices (mac, ip, hostname, alias) VALUES (?, ?, ?, ?)",
            (mac, ip, hostname, alias),
        )


def load_folder_baseline(folder_key: str) -> dict[str, dict[str, int | str]] | None:
    """Gibt None zurück, wenn der Ordner noch nie erfasst wurde, {} bei leerem Ordner."""
    with _db_session() as conn:
        tracked = conn.execute(
            "SELECT 1 FROM baseline_folders WHERE folder = ?",
            (folder_key,),
        ).fetchone()
        if tracked is None:
            return None
        rows = conn.execute(
            "SELECT rel_path, sha256, size, mtime_ns, text_snapshot FROM file_baselines WHERE folder = ?",
            (folder_key,),
        ).fetchall()
    result: dict[str, dict[str, int | str]] = {}
    for row in rows:
        entry: dict[str, int | str] = {
            "sha256": row["sha256"],
            "size": int(row["size"]),
            "mtime_ns": int(row["mtime_ns"]),
        }
        if row["text_snapshot"] is not None:
            entry["text_snapshot"] = row["text_snapshot"]
        result[row["rel_path"]] = entry
    return result


def save_folder_baseline(folder_key: str, entries: dict[str, dict[str, int | str]]) -> None:
    """Speichert die Baseline genau eines Ordners transaktionssicher in SQLite."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_session() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO baseline_folders (folder, updated_at) VALUES (?, ?)",
            (folder_key, now),
        )
        conn.execute("DELETE FROM file_baselines WHERE folder = ?", (folder_key,))
        rows = [
            (
                folder_key,
                rel_path,
                str(meta["sha256"]),
                int(meta["size"]),
                int(meta["mtime_ns"]),
                meta.get("text_snapshot"),
            )
            for rel_path, meta in entries.items()
        ]
        if rows:
            conn.executemany(
                "INSERT INTO file_baselines (folder, rel_path, sha256, size, mtime_ns, text_snapshot) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                rows,
            )
    update_baseline_integrity_seal()


def update_folder_text_snapshots(
    folder_key: str,
    entries: dict[str, dict[str, int | str]],
) -> None:
    with _db_session() as conn:
        for rel_path, meta in entries.items():
            snapshot = meta.get("text_snapshot")
            if isinstance(snapshot, str):
                conn.execute(
                    "UPDATE file_baselines SET text_snapshot = ? "
                    "WHERE folder = ? AND rel_path = ? AND sha256 = ?",
                    (snapshot, folder_key, rel_path, str(meta["sha256"])),
                )
    update_baseline_integrity_seal()


def compute_baseline_digest(conn: sqlite3.Connection) -> str:
    folders = conn.execute(
        "SELECT folder, updated_at FROM baseline_folders ORDER BY folder"
    ).fetchall()
    files = conn.execute(
        "SELECT folder, rel_path, sha256, size, mtime_ns, text_snapshot "
        "FROM file_baselines ORDER BY folder, rel_path"
    ).fetchall()
    payload = {
        "folders": [tuple(row) for row in folders],
        "files": [tuple(row) for row in files],
    }
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def update_baseline_integrity_seal(accept_current: bool = False) -> bool:
    global _BASELINE_INTEGRITY_COMPROMISED, _BASELINE_INTEGRITY_WARNING
    if _BASELINE_INTEGRITY_COMPROMISED and not accept_current:
        return False
    with _db_session() as conn:
        digest = compute_baseline_digest(conn)
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            ("baseline_integrity_digest", json.dumps(digest)),
        )
    save_json(INTEGRITY_FILE, {"version": 1, "baseline_digest": digest})
    if accept_current:
        _BASELINE_INTEGRITY_COMPROMISED = False
        _BASELINE_INTEGRITY_WARNING = ""
    return True


def verify_baseline_integrity(db_was_present: bool) -> list[str]:
    global _BASELINE_INTEGRITY_COMPROMISED, _BASELINE_INTEGRITY_WARNING
    issues: list[str] = []
    sidecar_exists = INTEGRITY_FILE.exists()
    sidecar_digest: str | None = None
    sidecar_error = ""
    if sidecar_exists:
        try:
            sidecar = json.loads(INTEGRITY_FILE.read_text(encoding="utf-8"))
            if (
                isinstance(sidecar, dict)
                and sidecar.get("version") == 1
                and isinstance(sidecar.get("baseline_digest"), str)
                and len(sidecar["baseline_digest"]) == 64
                and all(char in "0123456789abcdef" for char in sidecar["baseline_digest"])
            ):
                sidecar_digest = sidecar["baseline_digest"]
            else:
                sidecar_error = tr(
                    "Integritätsdatei hat ein ungültiges Format.",
                    "Integrity sidecar has an invalid format.",
                )
        except (OSError, json.JSONDecodeError) as error:
            sidecar_error = tr(
                f"Integritätsdatei kann nicht gelesen werden: {error}",
                f"Integrity sidecar cannot be read: {error}",
            )

    try:
        with _db_session() as conn:
            actual_digest = compute_baseline_digest(conn)
            marker_row = conn.execute(
                "SELECT value FROM settings WHERE key = 'baseline_integrity_digest'"
            ).fetchone()
        try:
            marker_digest = json.loads(marker_row["value"]) if marker_row else None
        except json.JSONDecodeError:
            marker_digest = None
            issues.append(
                tr(
                    "Integritätsmarker in der Watchman-Datenbank hat ein ungültiges Format.",
                    "Watchman database integrity marker has an invalid format.",
                )
            )
    except (sqlite3.DatabaseError, OSError) as error:
        issues.append(
            tr(
                f"Watchman-Datenbank kann nicht überprüft werden: {error}",
                f"Watchman database cannot be verified: {error}",
            )
        )
        marker_digest = None
        actual_digest = None

    if not db_was_present and sidecar_exists:
        issues.append(
            tr(
                "Watchman-Datenbank fehlte, obwohl die Integritätsdatei noch vorhanden war.",
                "Watchman database was missing while its integrity sidecar still existed.",
            )
        )
    elif sidecar_error:
        issues.append(sidecar_error)
    elif not issues and marker_digest is None and sidecar_digest is None:
        _BASELINE_INTEGRITY_COMPROMISED = False
        update_baseline_integrity_seal()
    elif not isinstance(marker_digest, str) or sidecar_digest is None:
        issues.append(
            tr(
                "Integritätsmarker in der Datenbank oder Integritätsdatei fehlt.",
                "Watchman database marker or integrity sidecar is missing.",
            )
        )
    elif actual_digest != marker_digest or marker_digest != sidecar_digest:
        issues.append(
            tr(
                "Datei-Baselines oder Datenbankzustand weichen vom gespeicherten Integritätssiegel ab.",
                "File baselines or database state differ from the saved integrity seal.",
            )
        )

    if issues:
        _BASELINE_INTEGRITY_COMPROMISED = True
        _BASELINE_INTEGRITY_WARNING = issues[0]
    else:
        _BASELINE_INTEGRITY_COMPROMISED = False
        _BASELINE_INTEGRITY_WARNING = ""
    return issues


def record_file_scan_status(
    folder_key: str,
    files_scanned: int,
    unreadable: int,
    limit_reached: bool,
    complete: bool,
) -> dict[str, str | int | None]:
    attempted_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_session() as conn:
        previous = conn.execute(
            "SELECT last_success_at FROM file_scan_status WHERE folder = ?",
            (folder_key,),
        ).fetchone()
        last_success = attempted_at if complete else (
            previous["last_success_at"] if previous is not None else None
        )
        conn.execute(
            "INSERT INTO file_scan_status "
            "(folder, last_attempt_at, last_success_at, files_scanned, unreadable, limit_reached) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(folder) DO UPDATE SET "
            "last_attempt_at=excluded.last_attempt_at, "
            "last_success_at=excluded.last_success_at, "
            "files_scanned=excluded.files_scanned, unreadable=excluded.unreadable, "
            "limit_reached=excluded.limit_reached",
            (folder_key, attempted_at, last_success, files_scanned, unreadable, int(limit_reached)),
        )
    return {
        "last_attempt_at": attempted_at,
        "last_success_at": last_success,
        "files_scanned": files_scanned,
        "unreadable": unreadable,
        "limit_reached": int(limit_reached),
    }


def load_file_scan_status(folder_key: str) -> dict[str, str | int | None] | None:
    with _db_session() as conn:
        row = conn.execute(
            "SELECT last_attempt_at, last_success_at, files_scanned, unreadable, limit_reached "
            "FROM file_scan_status WHERE folder = ?",
            (folder_key,),
        ).fetchone()
    if row is None:
        return None
    return dict(row)


def load_settings() -> dict[str, object]:
    """Lädt gespeicherte Sitzungseinstellungen aus SQLite."""
    with _db_session() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    result: dict[str, object] = {}
    for row in rows:
        try:
            result[row["key"]] = json.loads(row["value"])
        except json.JSONDecodeError:
            continue
    return result


def save_settings(state: dict) -> None:
    """Speichert aktuelle Einstellungen dauerhaft in der SQLite-Tabelle `settings`."""
    payload = {
        "lang": _LANG,
        "watch_dirs": [str(p) for p in state.get("watch_dirs", [])],
        "protected_dirs": [str(p) for p in state.get("protected_dirs", [])],
        "ping_subnet": bool(state.get("ping_subnet", False)),
        "network_target_mode": str(state.get("network_target_mode", "auto")),
        "network_target_value": str(state.get("network_target_value", "")),
        "interval": int(state.get("interval", 30)),
        "ignore_patterns": list(state.get("ignore_patterns", [])),
        "max_files": int(state.get("max_files", MAX_FILES)),
        "notifications": bool(state.get("notifications", False)),
        "text_diffs": bool(state.get("text_diffs", False)),
        "event_watch": bool(state.get("event_watch", False)),
    }
    with _db_session() as conn:
        conn.executemany(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            [(key, json.dumps(val, ensure_ascii=False)) for key, val in payload.items()],
        )


def autostart_config_path() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "LaunchAgents" / "com.watchman.security-monitor.plist"
    if sys.platform.startswith("linux"):
        return Path.home() / ".config" / "systemd" / "user" / "watchman.service"
    raise RuntimeError(tr("Autostart wird nur auf macOS und Linux unterstützt.", "Autostart is supported only on macOS and Linux."))


def quote_systemd_argument(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def manage_autostart(action: str, interval: int = 30) -> str:
    path = autostart_config_path()
    if action == "status":
        if not path.exists():
            return tr("Autostart ist nicht installiert.", "Autostart is not installed.")
        if sys.platform == "darwin":
            command = ["launchctl", "print", f"gui/{os.getuid()}/com.watchman.security-monitor"]
        else:
            command = ["systemctl", "--user", "is-active", "watchman.service"]
        try:
            result = subprocess.run(command, capture_output=True, text=True, check=False)
        except OSError as error:
            raise RuntimeError(str(error)) from error
        if result.returncode == 0:
            return tr("Autostart ist installiert und aktiv.", "Autostart is installed and active.")
        return tr("Autostart ist installiert, aber derzeit nicht aktiv.", "Autostart is installed but not currently active.")

    if action == "remove":
        if not path.exists():
            return tr("Autostart war nicht installiert.", "Autostart was not installed.")
        if sys.platform == "darwin":
            service = f"gui/{os.getuid()}/com.watchman.security-monitor"
            try:
                status = subprocess.run(
                    ["launchctl", "print", service],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError as error:
                raise RuntimeError(str(error)) from error
            command = ["launchctl", "bootout", service] if status.returncode == 0 else None
        else:
            command = ["systemctl", "--user", "disable", "--now", "watchman.service"]
        if command is not None:
            try:
                result = subprocess.run(command, capture_output=True, text=True, check=False)
            except OSError as error:
                raise RuntimeError(str(error)) from error
            if result.returncode != 0:
                raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "Autostart service could not be stopped.")
        path.unlink()
        if sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["systemctl", "--user", "daemon-reload"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
            except (OSError, subprocess.CalledProcessError) as error:
                detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)
                raise RuntimeError(detail) from error
        return tr("Autostart wurde entfernt.", "Autostart was removed.")

    if action != "install":
        raise ValueError(f"Unknown autostart action: {action}")

    executable = str(Path(sys.executable).resolve())
    script = str((BASE_DIR / "watchman.py").resolve())
    interval = max(5, int(interval))
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "darwin":
        service = f"gui/{os.getuid()}/com.watchman.security-monitor"
        try:
            status = subprocess.run(
                ["launchctl", "print", service],
                capture_output=True,
                text=True,
                check=False,
            )
            if status.returncode == 0:
                subprocess.run(
                    ["launchctl", "bootout", service],
                    capture_output=True,
                    text=True,
                    check=True,
                )
        except (OSError, subprocess.CalledProcessError) as error:
            detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)
            raise RuntimeError(detail) from error
        payload = {
            "Label": "com.watchman.security-monitor",
            "ProgramArguments": [executable, script, "--watch", str(interval)],
            "RunAtLoad": True,
            "KeepAlive": True,
            "StandardOutPath": str(BASE_DIR / "watchman-autostart.log"),
            "StandardErrorPath": str(BASE_DIR / "watchman-autostart-error.log"),
        }
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_bytes(plistlib.dumps(payload))
        os.replace(temporary, path)
        command = ["launchctl", "bootstrap", f"gui/{os.getuid()}", str(path)]
    else:
        contents = (
            "[Unit]\nDescription=Watchman home network and file monitor\n\n"
            "[Service]\nType=simple\n"
            f"ExecStart={quote_systemd_argument(executable)} {quote_systemd_argument(script)} --watch {interval}\n"
            "Restart=on-failure\nRestartSec=5\n\n"
            "[Install]\nWantedBy=default.target\n"
        )
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(contents, encoding="utf-8")
        os.replace(temporary, path)
        command = ["systemctl", "--user", "daemon-reload"]
        try:
            subprocess.run(command, capture_output=True, text=True, check=True)
            subprocess.run(
                ["systemctl", "--user", "enable", "--now", "watchman.service"],
                capture_output=True,
                text=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)
            raise RuntimeError(detail) from error
        return tr("Autostart installiert und gestartet.", "Autostart installed and started.")

    try:
        subprocess.run(command, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)
        raise RuntimeError(detail) from error
    return tr("Autostart installiert und gestartet.", "Autostart installed and started.")


def count_events() -> int:
    with _db_session() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])


def count_history_entries() -> int:
    with _db_session() as conn:
        events = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        scans = int(conn.execute("SELECT COUNT(*) FROM network_scans").fetchone()[0])
    return events + scans


def load_events(
    limit: int | None = None,
    kind: str | None = None,
    alerts_only: bool = False,
    search: str = "",
    include_status: bool = False,
) -> list[dict[str, object]]:
    """Lädt gespeicherte Ereignisse per SQL (älteste zuerst; optional gefiltert/durchsucht)."""
    clauses: list[str] = []
    params: list[object] = []
    if alerts_only:
        clauses.append("level IN ('alert', 'warn')")
    elif kind:
        clauses.append("kind = ?")
        params.append(kind)
    query_text = search.strip()
    if query_text:
        clauses.append("message LIKE ? COLLATE NOCASE")
        params.append(f"%{query_text}%")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    columns = "timestamp, kind, level, message"
    if include_status:
        columns += ", id, active, acknowledged_at, event_key"
    with _db_session() as conn:
        if limit is not None:
            rows = conn.execute(
                f"SELECT {columns} FROM events {where} ORDER BY id DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
            rows = list(reversed(rows))
        else:
            rows = conn.execute(
                f"SELECT {columns} FROM events {where} ORDER BY id ASC",
                params,
            ).fetchall()
    events: list[dict[str, object]] = []
    for row in rows:
        item: dict[str, object] = {
            "timestamp": row["timestamp"],
            "kind": row["kind"],
            "level": row["level"],
            "message": row["message"],
        }
        if include_status:
            item.update(
                {
                    "id": int(row["id"]),
                    "active": bool(row["active"]),
                    "acknowledged_at": row["acknowledged_at"],
                    "event_key": row["event_key"],
                }
            )
        events.append(item)
    return events


def record_network_scan(
    target: str,
    selection: str,
    sweep_status: str,
    active_devices: int,
    new_devices: int,
) -> None:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_session() as conn:
        conn.execute(
            """
            INSERT INTO network_scans
                (timestamp, target, selection, sweep_status, active_devices, new_devices)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (timestamp, target, selection, sweep_status, active_devices, new_devices),
        )
        conn.execute(
            "DELETE FROM network_scans WHERE id NOT IN (SELECT id FROM network_scans ORDER BY id DESC LIMIT ?)",
            (MAX_NETWORK_SCANS,),
        )


def load_network_scan_events(search: str = "") -> list[dict[str, str]]:
    with _db_session() as conn:
        rows = conn.execute(
            "SELECT timestamp, target, selection, sweep_status, active_devices, new_devices "
            "FROM network_scans ORDER BY id ASC"
        ).fetchall()
    status_labels = {
        "disabled": tr("aus", "off"),
        "completed": tr("abgeschlossen", "completed"),
        "skipped": tr("übersprungen", "skipped"),
        "unavailable": tr("nicht ermittelt", "unavailable"),
        "failed": tr("fehlgeschlagen", "failed"),
    }
    items = []
    for row in rows:
        target = row["target"] or tr("unbekannt", "unknown")
        if row["selection"].startswith("interface:"):
            selected_by = tr(f"Interface {row['selection'][10:]}", f"interface {row['selection'][10:]}")
        elif row["selection"] == "subnet":
            selected_by = tr("manuelles CIDR", "manual CIDR")
        else:
            selected_by = tr("automatisch", "automatic")
        message = tr(
            f"Scan: {target} ({selected_by}) · Ping-Sweep {status_labels.get(row['sweep_status'], row['sweep_status'])} "
            f"· Geräte {row['active_devices']} · neu {row['new_devices']}",
            f"Scan: {target} ({selected_by}) · ping sweep {status_labels.get(row['sweep_status'], row['sweep_status'])} "
            f"· devices {row['active_devices']} · new {row['new_devices']}",
        )
        items.append(
            {
                "timestamp": row["timestamp"],
                "kind": "network",
                "level": "info",
                "message": message,
            }
        )
    query = search.strip().casefold()
    return [item for item in items if not query or query in item["message"].casefold()]


def load_history_events(
    limit: int | None = None,
    kind: str | None = None,
    alerts_only: bool = False,
    search: str = "",
    include_status: bool = False,
) -> list[dict[str, object]]:
    events = load_events(kind=kind, alerts_only=alerts_only, search=search, include_status=include_status)
    if not alerts_only and kind in (None, "network"):
        events.extend(load_network_scan_events(search))
    events.sort(key=lambda item: item["timestamp"])
    if limit is not None:
        return events[-max(0, limit):] if limit > 0 else []
    return events


def record_event(
    kind: str,
    level: str,
    message: str,
    event_key: str | None = None,
    notify: bool = True,
) -> bool:
    """Protokolliert ein Ereignis atomar in SQLite und benachrichtigt bei neuen Alarmen."""
    if event_key is not None and event_key in _ACTIVE_EVENT_KEYS:
        return False

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_session() as conn:
        existing = None
        if event_key is not None:
            existing = conn.execute(
                "SELECT id FROM events WHERE event_key = ? AND active = 1 ORDER BY id DESC LIMIT 1",
                (event_key,),
            ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO events (timestamp, kind, level, message, event_key, active) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (timestamp, kind, level, message, event_key, int(event_key is not None)),
            )
        conn.execute(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)",
            (MAX_EVENTS,),
        )
    if event_key is not None:
        _ACTIVE_EVENT_KEYS.add(event_key)

    if existing is not None:
        return False
    if notify and level in ("alert", "warn"):
        title = tr("Watchman Alarm", "Watchman Alert") if level == "alert" else tr("Watchman Hinweis", "Watchman Warning")
        send_notification(title, message)
    return True


def load_recent_file_change_events(within_seconds: int = 3600) -> list[dict[str, object]]:
    """Liest kürzliche Dateiänderungs-Alarme (read-only) für die Auth-Korrelation."""
    if not DB_FILE.exists():
        return []
    cutoff = (datetime.now() - timedelta(seconds=max(60, within_seconds))).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    try:
        conn = sqlite3.connect(f"file:{DB_FILE}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT timestamp, kind, level, message FROM events "
                "WHERE kind = 'files' AND level IN ('alert', 'warn') AND timestamp >= ? "
                "ORDER BY id DESC LIMIT 200",
                (cutoff,),
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    return [
        {
            "timestamp": row["timestamp"],
            "kind": row["kind"],
            "level": row["level"],
            "message": row["message"],
        }
        for row in rows
    ]


def record_auth_audit(report: anomaly_detector.AnomalyReport) -> None:
    findings = report["findings"]
    active_keys = {f"auth:{finding['id']}" for finding in findings}
    clear_event_keys_except("auth:", active_keys)
    if report["status"] in {"unknown", "unsupported"}:
        detail = report["note"] or report["source"]
        record_event(
            "auth",
            "warn",
            tr(
                f"Auth-/Anomalieprüfung unvollständig ({report['source']}): {detail}",
                f"Auth/anomaly audit incomplete ({report['source']}): {detail}",
            ),
            notify=False,
        )
        return
    if not findings:
        record_event(
            "auth",
            "info",
            tr(
                f"Auth-/Anomalieprüfung abgeschlossen: {report['events_parsed']} Ereignis(se) geprüft, keine Anomalien.",
                f"Auth/anomaly audit completed: {report['events_parsed']} event(s) checked, no anomalies.",
            ),
        )
        return
    for finding in findings:
        level = "alert" if finding["severity"] in {"critical", "high"} else "warn"
        msg = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        record_event(
            "auth",
            level,
            msg,
            notify=False,
            event_key=f"auth:{finding['id']}",
        )
    critical_count = report["summary"]["critical"]
    send_notification(
        tr("Watchman Auth-Anomalie", "Watchman auth anomaly"),
        tr(
            f"{len(findings)} Befund(e) ({critical_count} kritisch) aus {report['source']}",
            f"{len(findings)} finding(s) ({critical_count} critical) from {report['source']}",
        ),
    )


def print_auth_audit_report(report: anomaly_detector.AnomalyReport) -> None:
    status_labels = {
        "ok": (tr("OK", "OK"), GREEN),
        "needs_attention": (tr("Handlungsbedarf", "Needs attention"), RED),
        "unknown": (tr("Nicht ermittelbar", "Unknown"), GOLD),
        "unsupported": (tr("Nicht unterstützt", "Unsupported"), DIM),
    }
    sev_colors = {
        "critical": RED,
        "high": RED,
        "medium": GOLD,
        "info": CYAN,
    }
    label, color = status_labels[report["status"]]
    print(style(tr("AUTH- & BRUTE-FORCE-ANALYSE (nur lesend)", "AUTH & BRUTE-FORCE AUDIT (read-only)"), CYAN))
    print(
        f"  {tr('Quelle', 'Source')}: {report['source']} · "
        f"{tr('Status', 'Status')}: {style(label, color)}"
    )
    print(
        f"  {tr('Geprüfte Ereignisse', 'Events parsed')}: {report['events_parsed']} "
        f"({tr('fehlgeschlagen', 'failed')}: {report['failed_count']}, "
        f"{tr('erfolgreich', 'success')}: {report['success_count']}, "
        f"{tr('Fenster', 'window')}: {report['window_seconds']}s, "
        f"{tr('Schwelle', 'threshold')}: {report['threshold']})"
    )
    if report["note"]:
        print(f"  {style('•', GOLD)} {report['note']}")
    if not report["findings"]:
        if report["status"] == "ok":
            print(f"  {style('•', GREEN)} {tr('Keine Brute-Force- oder Anomaliebefunde.', 'No brute-force or anomaly findings.')}")
        return
    for finding in report["findings"]:
        fcolor = sev_colors[finding["severity"]]
        detail = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        print(f"  {style('•', fcolor)} [{finding['severity'].upper()}] {detail}")
        if finding["correlated_files"]:
            for file_msg in finding["correlated_files"]:
                print(f"    ↳ {style(file_msg, DIM)}")


def record_dependency_audit(report: dependency_auditor.DependencyReport) -> None:
    findings = report["findings"]
    active_keys = {f"dep:{finding['id']}" for finding in findings}
    clear_event_keys_except("dep:", active_keys)
    if report["status"] == "unknown":
        detail = report["note"] or report["source"]
        record_event(
            "dependencies",
            "warn",
            tr(
                f"Dependency-Audit unvollständig ({report['source']}): {detail}",
                f"Dependency audit incomplete ({report['source']}): {detail}",
            ),
            notify=False,
        )
        return
    if report["offline"]:
        record_event(
            "dependencies",
            "info",
            tr(
                f"Dependency-Audit (offline): {len(report['manifests_scanned'])} Manifest(e), {report['dependencies_checked']} gepinnte Pakete.",
                f"Dependency audit (offline): {len(report['manifests_scanned'])} manifest(s), {report['dependencies_checked']} pinned package(s).",
            ),
            notify=False,
        )
        return
    if not findings:
        record_event(
            "dependencies",
            "info",
            tr(
                f"Dependency-Audit abgeschlossen: {report['dependencies_checked']} Paket(e) in {len(report['manifests_scanned'])} Manifest(en) ohne bekannte Schwachstellen.",
                f"Dependency audit completed: {report['dependencies_checked']} package(s) in {len(report['manifests_scanned'])} manifest(s) with no known vulnerabilities.",
            ),
        )
        return
    for finding in findings:
        level = "alert" if finding["severity"] in {"critical", "high"} else "warn"
        msg = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        record_event(
            "dependencies",
            level,
            msg,
            notify=False,
            event_key=f"dep:{finding['id']}",
        )
    critical_or_high = report["summary"]["critical"] + report["summary"]["high"]
    send_notification(
        tr("Watchman Dependency-Audit", "Watchman dependency audit"),
        tr(
            f"{len(findings)} Schwachstelle(n) ({critical_or_high} hoch/kritisch) gefunden.",
            f"{len(findings)} vulnerability(ies) ({critical_or_high} high/critical) found.",
        ),
    )


def print_dependency_audit_report(report: dependency_auditor.DependencyReport) -> None:
    status_labels = {
        "ok": (tr("OK", "OK"), GREEN),
        "needs_attention": (tr("Handlungsbedarf", "Needs attention"), RED),
        "unknown": (tr("Nicht ermittelbar", "Unknown"), GOLD),
    }
    sev_colors = {
        "critical": RED,
        "high": RED,
        "medium": GOLD,
        "info": CYAN,
    }
    label, color = status_labels[report["status"]]
    print(style(tr("DEPENDENCY-AUDITOR / CVE-CHECK (nur lesend)", "DEPENDENCY AUDITOR / CVE CHECK (read-only)"), CYAN))
    print(
        f"  {tr('Quelle', 'Source')}: {report['source']} · "
        f"{tr('Status', 'Status')}: {style(label, color)}"
    )
    print(
        f"  {tr('Manifeste', 'Manifests')}: {len(report['manifests_scanned'])} · "
        f"{tr('Gepinnte Pakete', 'Pinned packages')}: {report['dependencies_checked']} · "
        f"{tr('Ungepinnt', 'Unpinned')}: {report['unpinned_count']}"
    )
    if report["note"]:
        print(f"  {style('•', GOLD)} {report['note']}")
    if not report["findings"]:
        if report["status"] == "ok" and not report["offline"]:
            print(
                f"  {style('•', GREEN)} "
                f"{tr('Keine bekannten CVEs / Schwachstellen gefunden.', 'No known CVEs / vulnerabilities found.')}"
            )
        return
    for finding in report["findings"]:
        fcolor = sev_colors[finding["severity"]]
        detail = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        print(f"  {style('•', fcolor)} [{finding['severity'].upper()}] {detail}")
        for manifest_path in finding["manifests"][:3]:
            print(f"    ↳ {style(manifest_path, DIM)}")


def load_threat_intel_cache(
    indicator_type: str,
    value: str,
    ttl_seconds: int = threat_intel.DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, object] | None:
    cutoff = int(time.time()) - max(60, ttl_seconds)
    with _db_session() as conn:
        row = conn.execute(
            "SELECT verdict, score, provider, detail, checked_at FROM threat_intel_cache "
            "WHERE indicator_type = ? AND value = ? AND checked_at >= ?",
            (indicator_type, value, cutoff),
        ).fetchone()
    if row is None:
        return None
    return {
        "verdict": row["verdict"],
        "score": int(row["score"]),
        "provider": row["provider"],
        "detail": row["detail"],
        "checked_at": int(row["checked_at"]),
    }


def save_threat_intel_cache(
    indicator_type: str,
    value: str,
    verdict: str,
    score: int,
    provider: str,
    detail: str,
) -> None:
    with _db_session() as conn:
        conn.execute(
            "INSERT INTO threat_intel_cache (indicator_type, value, verdict, score, provider, detail, checked_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(indicator_type, value) DO UPDATE SET "
            "verdict = excluded.verdict, score = excluded.score, provider = excluded.provider, "
            "detail = excluded.detail, checked_at = excluded.checked_at",
            (indicator_type, value, verdict, int(score), provider, detail, int(time.time())),
        )


def load_baseline_sha256_indicators(limit: int = 20) -> list[threat_intel.Indicator]:
    if not DB_FILE.exists():
        return []
    try:
        conn = sqlite3.connect(f"file:{DB_FILE}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT DISTINCT sha256 FROM file_baselines WHERE length(sha256) = 64 LIMIT ?",
                (max(1, limit),),
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    return [
        threat_intel.Indicator(kind="sha256", value=str(row["sha256"]).lower(), origin="baseline")
        for row in rows
    ]


def record_threat_intel_audit(report: threat_intel.ThreatIntelReport) -> None:
    findings = report["findings"]
    active_keys = {f"ti:{finding['id']}" for finding in findings}
    clear_event_keys_except("ti:", active_keys)
    if report["status"] == "unknown":
        detail = report["note"] or tr("Kein Feed konfiguriert.", "No feed configured.")
        record_event(
            "threat_intel",
            "warn",
            tr(
                f"Threat-Intel-Prüfung unvollständig: {detail}",
                f"Threat-intel audit incomplete: {detail}",
            ),
            notify=False,
        )
        return
    if not findings:
        record_event(
            "threat_intel",
            "info",
            tr(
                f"Threat-Intel-Prüfung abgeschlossen: {report['indicators_checked']} Indikator(en) unauffällig.",
                f"Threat-intel audit completed: {report['indicators_checked']} indicator(s) clean.",
            ),
        )
        return
    for finding in findings:
        level = "alert" if finding["verdict"] == "malicious" else "warn"
        msg = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        record_event(
            "threat_intel",
            level,
            msg,
            notify=False,
            event_key=f"ti:{finding['id']}",
        )
    mal_count = report["summary"]["malicious"]
    send_notification(
        tr("Watchman Threat-Intel-Fund", "Watchman threat-intel finding"),
        tr(
            f"{len(findings)} Treffer ({mal_count} bösartig).",
            f"{len(findings)} hit(s) ({mal_count} malicious).",
        ),
    )


def print_threat_intel_report(report: threat_intel.ThreatIntelReport) -> None:
    status_labels = {
        "ok": (tr("OK", "OK"), GREEN),
        "needs_attention": (tr("Handlungsbedarf", "Needs attention"), RED),
        "unknown": (tr("Nicht ermittelbar", "Unknown"), GOLD),
    }
    verdict_colors = {
        "malicious": RED,
        "suspicious": GOLD,
        "clean": GREEN,
        "unknown": DIM,
    }
    label, color = status_labels[report["status"]]
    providers = ", ".join(report["providers_active"]) or tr("keine", "none")
    print(style(tr("THREAT-INTEL-ENRICHER (nur lesend)", "THREAT-INTEL ENRICHER (read-only)"), CYAN))
    print(
        f"  {tr('Feeds', 'Feeds')}: {providers} · "
        f"{tr('Status', 'Status')}: {style(label, color)}"
    )
    print(
        f"  {tr('Geprüft', 'Checked')}: {report['indicators_checked']} · "
        f"{tr('Private IPs übersprungen', 'Private IPs skipped')}: {report['skipped_private_ips']} · "
        f"{tr('Cache-Treffer', 'Cache hits')}: {report['cache_hits']}"
    )
    if report["note"]:
        print(f"  {style('•', GOLD)} {report['note']}")
    if not report["findings"]:
        if report["status"] == "ok":
            print(
                f"  {style('•', GREEN)} "
                f"{tr('Keine verdächtigen oder bösartigen Indikatoren gefunden.', 'No suspicious or malicious indicators found.')}"
            )
        return
    for finding in report["findings"]:
        vcolor = verdict_colors[finding["verdict"]]
        detail = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        print(f"  {style('•', vcolor)} [{finding['verdict'].upper()}] {detail}")


def record_permission_audit(report: permission_audit.PermissionReport) -> None:
    findings = report["findings"]
    active_keys = {f"perm:{finding['id']}" for finding in findings}
    clear_event_keys_except("perm:", active_keys)
    if not findings:
        record_event(
            "permissions",
            "info",
            tr(
                f"Rechte-Audit abgeschlossen: {len(report['checks_run'])} Prüfung(en) ohne Befund.",
                f"Permission audit completed: {len(report['checks_run'])} check(s) with no findings.",
            ),
        )
        return
    for finding in findings:
        level = "alert" if finding["severity"] in {"critical", "high"} else "warn"
        msg = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        record_event(
            "permissions",
            level,
            msg,
            notify=False,
            event_key=f"perm:{finding['id']}",
        )
    crit_or_high = report["summary"]["critical"] + report["summary"]["high"]
    send_notification(
        tr("Watchman Rechte-Audit", "Watchman permission audit"),
        tr(
            f"{len(findings)} Befund(e) ({crit_or_high} hoch/kritisch).",
            f"{len(findings)} finding(s) ({crit_or_high} high/critical).",
        ),
    )


def print_permission_audit_report(report: permission_audit.PermissionReport) -> None:
    status_labels = {
        "ok": (tr("OK", "OK"), GREEN),
        "needs_attention": (tr("Handlungsbedarf", "Needs attention"), RED),
        "unknown": (tr("Nicht ermittelbar", "Unknown"), GOLD),
    }
    sev_colors = {"critical": RED, "high": RED, "medium": GOLD, "info": CYAN}
    label, color = status_labels[report["status"]]
    print(style(tr("PRIVILEGE- & PERMISSION-AUDIT (nur lesend)", "PRIVILEGE & PERMISSION AUDIT (read-only)"), CYAN))
    print(
        f"  {tr('Plattform', 'Platform')}: {report['platform']} · "
        f"{tr('Status', 'Status')}: {style(label, color)} · "
        f"{tr('Checks', 'Checks')}: {', '.join(report['checks_run'])}"
    )
    if report["note"]:
        print(f"  {style('•', GOLD)} {report['note']}")
    if not report["findings"]:
        print(
            f"  {style('•', GREEN)} "
            f"{tr('Keine unsicheren Berechtigungen oder SUID/Cron-Risiken gefunden.', 'No insecure permissions or SUID/cron risks found.')}"
        )
        return
    for finding in report["findings"]:
        fcolor = sev_colors[finding["severity"]]
        detail = finding["detail_de"] if _LANG == "de" else finding["detail_en"]
        rec = finding["recommendation_de"] if _LANG == "de" else finding["recommendation_en"]
        print(f"  {style('•', fcolor)} [{finding['severity'].upper()}] {detail}")
        print(f"    {tr('Empfehlung', 'Recommendation')}: {rec}")


def record_security_audit(report: SecurityAuditReport) -> None:
    findings = [check for check in report["checks"] if check["status"] != "ok"]
    active_keys = {f"security:{check['id']}" for check in findings}
    clear_event_keys_except("security:", active_keys)
    if not findings:
        count = len(report["checks"])
        record_event(
            "security",
            "info",
            tr(
                f"Sicherheitsprüfung abgeschlossen: {count} Prüfung(en) ohne Befund.",
                f"Security audit completed: {count} check(s) with no findings.",
            ),
        )
        return
    for check in findings:
        level = "alert" if check["status"] == "needs_attention" else "warn"
        record_event(
            "security",
            level,
            tr(
                f"{check['label']}: {check['status']} — {check['detail']}",
                f"{check['label']}: {check['status']} — {check['detail']}",
            ),
            notify=False,
            event_key=f"security:{check['id']}",
        )
    labels = ", ".join(check["label"] for check in findings[:3])
    if len(findings) > 3:
        labels += tr(f" und {len(findings) - 3} weitere", f" and {len(findings) - 3} more")
    send_notification(
        tr("Watchman Sicherheitsbefund", "Watchman security finding"),
        tr(
            f"{len(findings)} Befund(e): {labels}",
            f"{len(findings)} finding(s): {labels}",
        ),
    )


def clear_event_keys(prefix: str) -> None:
    clear_event_keys_except(prefix, set())


def clear_event_keys_except(prefix: str, keep_keys: set[str]) -> None:
    resolved: list[tuple[int, str]] = []
    with _db_session() as conn:
        rows = conn.execute(
            "SELECT id, event_key FROM events WHERE active = 1 AND event_key IS NOT NULL"
        ).fetchall()
        for row in rows:
            key = str(row["event_key"])
            if key.startswith(prefix) and key not in keep_keys:
                conn.execute("UPDATE events SET active = 0 WHERE id = ?", (row["id"],))
                resolved.append((int(row["id"]), key))
    for _, key in resolved:
        _ACTIVE_EVENT_KEYS.discard(key)


def acknowledge_event(event_id: int) -> bool:
    acknowledged_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_session() as conn:
        cursor = conn.execute(
            "UPDATE events SET acknowledged_at = ? "
            "WHERE id = ? AND active = 1 AND level IN ('alert', 'warn') "
            "AND acknowledged_at IS NULL",
            (acknowledged_at, event_id),
        )
    return cursor.rowcount == 1


def clear_events_file() -> None:
    with _db_session() as conn:
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM network_scans")
    _ACTIVE_EVENT_KEYS.clear()


def export_events(
    events: list[dict[str, str]],
    fmt: str,
    out_path: Path | None = None,
    redact: bool = False,
) -> Path:
    """Exportiert Ereignisse als Markdown (.md), JSON (.json) oder CSV (.csv)."""
    ext = fmt.lower().lstrip(".")
    if ext not in ("md", "json", "csv"):
        raise ValueError(f"Unbekanntes Export-Format: {fmt}")
    if out_path is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = BASE_DIR / f"watchman_export_{stamp}.{ext}"
    else:
        out_path = out_path.expanduser().resolve()

    export_items = [
        {**item, "message": "[REDACTED]"} if redact else item
        for item in events
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(f"{out_path.suffix}.tmp")
    try:
        if ext == "json":
            with tmp_path.open("w", encoding="utf-8") as file:
                json.dump(export_items, file, indent=2, ensure_ascii=False)
        elif ext == "csv":
            with tmp_path.open("w", encoding="utf-8", newline="") as file:
                writer = csv.writer(file)
                writer.writerow(["timestamp", "kind", "level", "message"])
                for item in export_items:
                    writer.writerow([
                        item.get("timestamp", ""),
                        item.get("kind", ""),
                        item.get("level", ""),
                        item.get("message", ""),
                    ])
        else:
            lines = [
                tr("# Watchman Ereignis-Bericht", "# Watchman Event Report"),
                "",
                f"{tr('Erstellt', 'Generated')}: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
                f"{tr('Einträge', 'Entries')}: {len(export_items)}",
                "",
                tr("| Zeitstempel | Bereich | Stufe | Nachricht |", "| Timestamp | Scope | Level | Message |"),
                "| --- | --- | --- | --- |",
            ]
            for item in export_items:
                ts = str(item.get("timestamp", "")).replace("|", "\\|")
                kind = str(item.get("kind", "")).replace("|", "\\|")
                level = str(item.get("level", "")).replace("|", "\\|")
                msg = str(item.get("message", "")).replace("|", "\\|").replace("\n", " ")
                lines.append(f"| {ts} | {kind} | {level} | {msg} |")
            with tmp_path.open("w", encoding="utf-8") as file:
                file.write("\n".join(lines) + "\n")
        os.replace(tmp_path, out_path)
    except OSError:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return out_path


def format_device_name(info: dict[str, str], known_info: dict[str, str] | None = None) -> str:
    """Gibt einen lesbaren Namen (Spitzname vor Hostname) zurück."""
    alias = (info.get("alias") or (known_info or {}).get("alias") or "").strip()
    hostname = (info.get("hostname") or (known_info or {}).get("hostname") or "").strip()
    if alias and hostname and alias != hostname:
        return f" ({alias} · {hostname})"
    if alias:
        return f" ({alias})"
    if hostname:
        return f" ({hostname})"
    return ""


# ---------------------------------------------------------------------------
# Modul 1: Heimnetz- / IP-Scanner (ARP-Tabelle + optionaler Ping-Sweep)
# ---------------------------------------------------------------------------

def _parse_ipv4_interface(value: str) -> ipaddress.IPv4Interface | None:
    try:
        interface = ipaddress.ip_interface(value.strip())
    except ValueError:
        return None
    if not isinstance(interface, ipaddress.IPv4Interface):
        return None
    if (
        interface.ip.is_loopback
        or interface.ip.is_link_local
        or interface.ip.is_unspecified
        or interface.ip.is_multicast
    ):
        return None
    return interface


def detect_local_interface() -> ipaddress.IPv4Interface | None:
    """Findet die IPv4-Schnittstelle, über die die Standardroute läuft."""
    try:
        if sys.platform == "darwin":
            route_result = subprocess.run(
                ["route", "-n", "get", "default"],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            interface_match = re.search(r"^\s*interface:\s*(\S+)", route_result.stdout, re.MULTILINE)
            if not interface_match:
                return None
            config = subprocess.run(
                ["ifconfig", interface_match.group(1)],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            address_match = re.search(
                r"^\s*inet\s+(\d+(?:\.\d+){3})\s+netmask\s+(0x[0-9a-fA-F]+|\d+(?:\.\d+){3})",
                config.stdout,
                re.MULTILINE,
            )
            if not address_match:
                return None
            address, netmask = address_match.groups()
            if netmask.startswith("0x"):
                netmask = str(ipaddress.IPv4Address(int(netmask, 16)))
            return _parse_ipv4_interface(f"{address}/{netmask}")

        if sys.platform.startswith("win"):
            command = (
                "$route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' "
                "| Sort-Object RouteMetric | Select-Object -First 1; "
                "if ($route) { "
                "$address = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $route.InterfaceIndex "
                "| Where-Object { $_.AddressState -eq 'Preferred' } | Select-Object -First 1; "
                "if ($address) { '{0}/{1}' -f $address.IPAddress, $address.PrefixLength } }"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            return _parse_ipv4_interface(result.stdout)

        if sys.platform.startswith("linux"):
            route_result = subprocess.run(
                ["ip", "-o", "-4", "route", "get", "192.0.2.1"],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            device_match = re.search(r"\bdev\s+(\S+)", route_result.stdout)
            source_match = re.search(r"\bsrc\s+(\d+(?:\.\d+){3})", route_result.stdout)
            if not device_match or not source_match:
                return None
            addresses = subprocess.run(
                ["ip", "-o", "-4", "addr", "show", "dev", device_match.group(1)],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            for cidr in re.findall(r"\binet\s+(\d+(?:\.\d+){3}/\d+)", addresses.stdout):
                interface = _parse_ipv4_interface(cidr)
                if interface and str(interface.ip) == source_match.group(1):
                    return interface
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return None


def detect_named_interface(interface_name: str) -> ipaddress.IPv4Interface | None:
    """Findet eine IPv4-Adresse mit Präfix für eine ausdrücklich benannte Schnittstelle."""
    if not interface_name.strip():
        return None

    try:
        if sys.platform.startswith("linux"):
            result = subprocess.run(
                ["ip", "-o", "-4", "addr", "show", "dev", interface_name],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            for cidr in re.findall(r"\binet\s+(\d+(?:\.\d+){3}/\d+)", result.stdout):
                interface = _parse_ipv4_interface(cidr)
                if interface:
                    return interface
            return None

        if sys.platform == "darwin":
            result = subprocess.run(
                ["ifconfig", interface_name],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            address_match = re.search(
                r"^\s*inet\s+(\d+(?:\.\d+){3})\s+netmask\s+(0x[0-9a-fA-F]+|\d+(?:\.\d+){3})",
                result.stdout,
                re.MULTILINE,
            )
            if not address_match:
                return None
            address, netmask = address_match.groups()
            if netmask.startswith("0x"):
                netmask = str(ipaddress.IPv4Address(int(netmask, 16)))
            return _parse_ipv4_interface(f"{address}/{netmask}")

        if sys.platform.startswith("win"):
            command = (
                "Get-NetIPAddress -AddressFamily IPv4 | "
                "Select-Object InterfaceAlias, IPAddress, PrefixLength | "
                "ConvertTo-Json -Compress"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            if not result.stdout.strip():
                return None
            addresses = json.loads(result.stdout.lstrip("\ufeff"))
            if isinstance(addresses, dict):
                addresses = [addresses]
            for address in addresses:
                if not isinstance(address, dict):
                    continue
                alias = address.get("InterfaceAlias")
                if not isinstance(alias, str) or alias.casefold() != interface_name.casefold():
                    continue
                cidr = f"{address['IPAddress']}/{address['PrefixLength']}"
                interface = _parse_ipv4_interface(cidr)
                if interface:
                    return interface
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return None
    return None


def normalize_network_target(mode: object, value: object) -> tuple[str, str]:
    if mode == "auto":
        return "auto", ""
    if mode == "interface" and isinstance(value, str) and value.strip():
        return "interface", value.strip()
    if mode == "subnet" and isinstance(value, str):
        interface = _parse_ipv4_interface(value)
        if interface:
            return "subnet", str(interface)
    return "auto", ""


def resolve_network_target(mode: str, value: str) -> tuple[ipaddress.IPv4Interface | None, str]:
    if mode == "subnet":
        interface = _parse_ipv4_interface(value)
        if interface:
            return interface, "subnet"
        print(
            style(
                tr("  Gespeichertes CIDR ist ungültig; verwende die automatische Erkennung.",
                   "  Saved CIDR is invalid; falling back to automatic detection."),
                GOLD,
            )
        )
    elif mode == "interface":
        interface = detect_named_interface(value)
        if interface:
            return interface, value
        print(
            style(
                tr(
                    f"  Schnittstelle {value!r} nicht verfügbar; verwende die automatische Erkennung.",
                    f"  Interface {value!r} is unavailable; falling back to automatic detection.",
                ),
                GOLD,
            )
        )
    elif mode != "auto":
        print(
            style(
                tr("  Netzwerkauswahl ungültig; verwende die automatische Erkennung.",
                   "  Network target is invalid; falling back to automatic detection."),
                GOLD,
            )
        )
    return detect_local_interface(), "auto"


def ping_host(ip: str) -> None:
    if sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-W", "300", ip]
    elif sys.platform.startswith("win"):
        cmd = ["ping", "-n", "1", "-w", "300", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def ping_local_subnet(local_interface: ipaddress.IPv4Interface) -> bool:
    network = local_interface.network
    hosts: list[str] = []
    for host in network.hosts():
        if host == local_interface.ip:
            continue
        if len(hosts) >= MAX_PING_SWEEP_HOSTS:
            print(
                style(
                    tr(
                        f"  Ping-Sweep übersprungen: Subnetz hat mehr als {MAX_PING_SWEEP_HOSTS} mögliche Ziele.",
                        f"  Ping sweep skipped: subnet has more than {MAX_PING_SWEEP_HOSTS} possible targets.",
                    ),
                    GOLD,
                )
            )
            return False
        hosts.append(str(host))
    print(f"  {style('●', CYAN)} {tr('Aktualisiere Heimnetz-Liste', 'Refreshing local network list')} ({network})...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as executor:
        list(executor.map(ping_host, hosts))
    return True


def parse_arp_output(output: str) -> dict[str, dict[str, str]]:
    devices: dict[str, dict[str, str]] = {}
    pattern = re.compile(
        r"(?P<host>[^\s(]+)?\s*\((?P<ip>\d+\.\d+\.\d+\.\d+)\)\s+at\s+(?P<mac>(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2})"
    )
    for line in output.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        ip = match.group("ip")
        mac = ":".join(part.zfill(2) for part in match.group("mac").lower().split(":"))
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        if ip.startswith("224.") or ip.startswith("239.") or ip.endswith(".255"):
            continue
        raw_host = (match.group("host") or "").strip()
        hostname = "" if raw_host in ("", "?") else raw_host
        devices[mac] = {"ip": ip, "hostname": hostname}
    return devices


def read_arp_table() -> dict[str, dict[str, str]]:
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        print(style(tr(f"  Hinweis: `arp -a` konnte nicht ausgeführt werden ({error}).", f"  Note: Could not run `arp -a` ({error})."), GOLD))
        return {}
    return parse_arp_output(result.stdout)


def run_network_check(
    ping_subnet: bool,
    reset: bool = False,
    network_interface: ipaddress.IPv4Interface | None = None,
    network_target_mode: str = "auto",
    network_target_value: str = "",
) -> tuple[int, int]:
    """Führt den Heimnetz-Check aus. Rückgabe: (aktive Geräte, neue Geräte)."""
    print(style(tr("╭─ HEIMNETZ-CHECK ─────────────────────────────────────", "╭─ NETWORK CHECK ──────────────────────────────────────"), CYAN))
    print(f"{style('│', CYAN)} {style(tr('Prüft bekannte & neue Geräte über die ARP-Tabelle.', 'Checks known & new devices via the ARP table.'), DIM)}")
    print(style("╰──────────────────────────────────────────────────────", CYAN))

    scan_target = ""
    selection = (
        f"interface:{network_target_value}"
        if network_target_mode == "interface"
        else "subnet" if network_target_mode == "subnet" else "auto"
    )
    sweep_status = "disabled"
    if ping_subnet:
        if network_interface:
            local_interface, target_label = network_interface, "auto"
        else:
            local_interface, target_label = resolve_network_target(network_target_mode, network_target_value)
        if local_interface:
            scan_target = str(local_interface.network)
            if target_label == "auto" and network_target_mode != "auto":
                selection = "auto"
            elif target_label == "subnet":
                selection = "subnet"
            elif target_label != "auto":
                selection = f"interface:{target_label}"
            interface_note = (
                tr(f" über {target_label}", f" via {target_label}")
                if target_label not in ("auto", "subnet")
                else ""
            )
            print(
                style(
                    tr(
                        f"  Scan-Ziel: {local_interface.network}{interface_note}",
                        f"  Scan target: {local_interface.network}{interface_note}",
                    ),
                    DIM,
                )
            )
            try:
                sweep_status = "completed" if ping_local_subnet(local_interface) else "skipped"
            except (OSError, subprocess.SubprocessError) as error:
                sweep_status = "failed"
                print(
                    style(
                        tr(f"  Ping-Sweep fehlgeschlagen: {error}", f"  Ping sweep failed: {error}"),
                        GOLD,
                    )
                )
        else:
            sweep_status = "unavailable"
            print(
                style(
                    tr(
                        "  Hinweis: Subnetz der Standardroute unbekannt (Ping-Sweep übersprungen).",
                        "  Note: Could not determine default-route subnet (ping sweep skipped).",
                    ),
                    GOLD,
                )
            )

    current = read_arp_table()
    if not current:
        clear_event_keys("net:")
        print(f"  {style('•', GOLD)} {tr('Keine Geräte in der ARP-Tabelle gefunden.', 'No devices found in the ARP table.')}\n")
        record_network_scan(scan_target, selection, sweep_status, 0, 0)
        return (0, 0)

    known: dict[str, dict[str, str]] = {} if reset else load_devices()
    first_run = not known
    new_macs = sorted(mac for mac in current if mac not in known)
    seen_macs = sorted(mac for mac in current if mac in known)

    if first_run:
        clear_event_keys("net:")
    else:
        active_network_keys = {f"net:new:{mac}" for mac in new_macs}
        active_network_keys.update(
            f"net:ip:{mac}:{current[mac]['ip']}"
            for mac in seen_macs
            if known[mac].get("ip") and known[mac].get("ip") != current[mac]["ip"]
        )
        clear_event_keys_except("net:", active_network_keys)

    if first_run:
        print(f"  {style('✓', GREEN)} {tr(f'Erster Lauf: {len(current)} Gerät(e) als Vergleichsstand gespeichert.', f'First run: saved {len(current)} device(s) as baseline.')}")
        record_event("network", "info", tr(f"Geräte-Basis gespeichert ({len(current)} Geräte)", f"Device baseline saved ({len(current)} devices)"))
    elif new_macs:
        print(f"  {style('!', RED)} {style(tr(f'{len(new_macs)} NEUE(S) Gerät(e) entdeckt!', f'{len(new_macs)} NEW device(s) detected!'), RED)}")
    else:
        print(f"  {style('✓', GREEN)} {tr(f'Alles ruhig – keine unbekannten neuen Geräte ({len(current)} aktiv).', f'All clear – no unknown new devices ({len(current)} active).')}")

    new_network_alerts = 0
    for mac in new_macs:
        info = current[mac]
        name = format_device_name(info)
        badge = style(tr(" [NEU!]", " [NEW!]"), RED) if not first_run else style(tr(" [Basis]", " [Base]"), DIM)
        print(f"  {style('┃', RED if not first_run else GREEN)} {info['ip']:<15} MAC {mac}{name}{badge}")
        if not first_run:
            if record_event(
                "network",
                "alert",
                tr(f"Neues Gerät: {info['ip']} · {mac}{name}", f"New device: {info['ip']} · {mac}{name}"),
                event_key=f"net:new:{mac}",
                notify=False,
            ):
                new_network_alerts += 1

    for mac in seen_macs:
        info = current[mac]
        known_info = known.get(mac, {})
        name = format_device_name(info, known_info)
        ip_changed = ""
        old_ip = known_info.get("ip")
        if old_ip and old_ip != info["ip"]:
            ip_changed = style(tr(f"  (vorher {old_ip})", f"  (was {old_ip})"), GOLD)
            if record_event(
                "network",
                "warn",
                tr(f"IP gewechselt: {mac}{name} {old_ip} → {info['ip']}", f"IP changed: {mac}{name} {old_ip} → {info['ip']}"),
                event_key=f"net:ip:{mac}:{info['ip']}",
                notify=False,
            ):
                new_network_alerts += 1
        print(f"  {style('┃', DIM)} {info['ip']:<15} MAC {mac}{name}{ip_changed}")

    if new_network_alerts:
        send_notification(
            tr("Watchman Netzwerkalarme", "Watchman network alerts"),
            tr(
                f"{new_network_alerts} neue Netzwerkänderung(en); Details stehen im Verlauf.",
                f"{new_network_alerts} new network change(s); see History for details.",
            ),
        )

    if first_run:
        # Vorhandene Spitznamen beim Reset beibehalten
        existing = load_devices() if reset else {}
        merged: dict[str, dict[str, str]] = {}
        for mac, info in current.items():
            entry = dict(info)
            if isinstance(existing.get(mac), dict):
                alias = (existing[mac].get("alias") or "").strip()
                if alias:
                    entry["alias"] = alias
            merged[mac] = entry
        save_devices(merged)
        print(style(f"  {tr('Gespeichert in', 'Saved to')}: {DB_FILE.name}\n", DIM))
        record_network_scan(scan_target, selection, sweep_status, len(current), 0)
        return (len(current), 0)

    if new_macs:
        print(style(tr(f"  Hinweis: Neue Geräte bleiben markiert bis [X] Basis neu setzen ({DB_FILE.name}).", f"  Note: New devices stay flagged until [X] Reset baseline ({DB_FILE.name}).") + "\n", DIM))
    else:
        print(style(f"  {tr('Vergleichsstand', 'Baseline')}: {DB_FILE.name}\n", DIM))
    record_network_scan(scan_target, selection, sweep_status, len(current), len(new_macs))
    return (len(current), len(new_macs))


_MACOS_ACL_MARKER_PATTERN = re.compile(r"^[bcdlps-][rwxStTs-]{9}\+")


def _count_macos_acl_entries(paths: list[Path]) -> tuple[int, bool]:
    acl_count = 0
    for offset in range(0, len(paths), 64):
        batch = paths[offset : offset + 64]
        try:
            result = subprocess.run(
                ["/bin/ls", "-lde", *[str(path) for path in batch]],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return acl_count, False
        if result.returncode != 0:
            return acl_count, False
        acl_count += sum(
            _MACOS_ACL_MARKER_PATTERN.match(line) is not None
            for line in (result.stdout or "").splitlines()
        )
    return acl_count, True


def load_protected_directories_read_only() -> tuple[list[str], SecurityCheck | None]:
    if not DB_FILE.exists():
        return [], None
    try:
        connection = sqlite3.connect(f"{DB_FILE.resolve().as_uri()}?mode=ro", uri=True)
        try:
            row = connection.execute(
                "SELECT value FROM settings WHERE key = ?",
                ("protected_dirs",),
            ).fetchone()
        finally:
            connection.close()
    except sqlite3.Error as error:
        return [], {
            "id": "protected_dir_profile",
            "label": tr("Profil geschützter Ordner", "Protected folder profile"),
            "status": "unknown",
            "detail": tr(
                f"Profil konnte nicht lesend geladen werden: {error}",
                f"Could not read the saved profile: {error}",
            ),
            "recommendation": tr(
                "Datenbank und Ordnerauswahl prüfen.",
                "Check the database and folder selection.",
            ),
        }

    if row is None:
        return [], None
    try:
        value = json.loads(row[0])
    except (TypeError, json.JSONDecodeError) as error:
        value = None
        detail = tr(
            f"Gespeicherte Ordnerliste ist ungültig: {error}",
            f"Saved folder list is invalid: {error}",
        )
    else:
        detail = tr(
            "Gespeicherte Ordnerliste hat ein ungültiges Format.",
            "Saved folder list has an invalid format.",
        )
    if not isinstance(value, list) or any(not isinstance(path, str) for path in value):
        return [], {
            "id": "protected_dir_profile",
            "label": tr("Profil geschützter Ordner", "Protected folder profile"),
            "status": "unknown",
            "detail": detail,
            "recommendation": tr(
                "Ordnerprofil in den Einstellungen erneut speichern.",
                "Save the folder profile again in Settings.",
            ),
        }
    return value, None


def load_notifications_read_only() -> tuple[bool, str | None]:
    if not DB_FILE.exists():
        return False, None
    try:
        connection = sqlite3.connect(f"{DB_FILE.resolve().as_uri()}?mode=ro", uri=True)
        try:
            row = connection.execute(
                "SELECT value FROM settings WHERE key = ?",
                ("notifications",),
            ).fetchone()
        finally:
            connection.close()
    except sqlite3.Error as error:
        return False, str(error)
    if row is None:
        return False, None
    try:
        value = json.loads(row[0])
    except (TypeError, json.JSONDecodeError) as error:
        return False, f"invalid notifications setting: {error}"
    if not isinstance(value, bool):
        return False, "invalid notifications setting format"
    return value, None


def audit_protected_directory(raw_path: str) -> SecurityCheck:
    path = Path(raw_path).expanduser().absolute()
    label = tr("Ordner-Berechtigungen", "Folder permissions")
    recommendation = tr(
        "Schreibrechte und ACLs für diesen Ordner prüfen.",
        "Review write permissions and ACLs for this folder.",
    )
    if sys.platform != "darwin":
        return {
            "id": f"protected_dir:{raw_path}",
            "label": f"{label}: {raw_path}",
            "status": "unsupported",
            "detail": tr(
                "Diese Ordnerprüfung wird derzeit nur unter macOS unterstützt.",
                "This folder check is currently supported on macOS only.",
            ),
            "recommendation": recommendation,
        }

    try:
        root_info = path.lstat()
    except OSError as error:
        return {
            "id": f"protected_dir:{raw_path}",
            "label": f"{label}: {path}",
            "status": "unknown",
            "detail": tr(f"Ordner nicht lesbar: {error}", f"Could not inspect folder: {error}"),
            "recommendation": recommendation,
        }
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        return {
            "id": f"protected_dir:{raw_path}",
            "label": f"{label}: {path}",
            "status": "unknown",
            "detail": tr(
                "Pfad ist kein echtes Verzeichnis oder ein symbolischer Link.",
                "Path is not a directory or is a symbolic link.",
            ),
            "recommendation": recommendation,
        }

    group_writable = 0
    other_writable = 0
    scanned = 1
    incomplete = False
    limit_reached = False
    scan_errors = 0
    acl_paths = [path]

    def inspect_mode(mode: int) -> None:
        nonlocal group_writable, other_writable
        if mode & stat.S_IWGRP:
            group_writable += 1
        if mode & stat.S_IWOTH:
            other_writable += 1

    inspect_mode(root_info.st_mode)

    pending = [path]
    while pending:
        current = pending.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    if scanned >= MAX_PROTECTED_FOLDER_ENTRIES:
                        incomplete = True
                        limit_reached = True
                        pending.clear()
                        break
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        incomplete = True
                        scan_errors += 1
                        scanned += 1
                        continue
                    scanned += 1
                    if not stat.S_ISLNK(info.st_mode):
                        inspect_mode(info.st_mode)
                        entry_path = Path(entry.path)
                        acl_paths.append(entry_path)
                        if stat.S_ISDIR(info.st_mode):
                            pending.append(entry_path)
        except OSError:
            incomplete = True
            scan_errors += 1
        if limit_reached:
            break

    acl_count, acl_complete = _count_macos_acl_entries(acl_paths)
    if group_writable or other_writable:
        status: SecurityStatus = "needs_attention"
        detail = tr(
            f"Schreibbits gefunden: Gruppe {group_writable}, andere {other_writable}; geprüft {scanned} Einträge.",
            f"Write bits found: group {group_writable}, other users {other_writable}; inspected {scanned} entries.",
        )
        if acl_count:
            detail += tr(
                f" ACLs auf {acl_count} Einträgen; Rechte nicht ausgewertet.",
                f" ACLs found on {acl_count} entries; ACL rights not evaluated.",
            )
    else:
        detail = tr(
            f"Keine Gruppen-/Andere-Schreibbits gefunden; geprüft {scanned} Einträge.",
            f"No group/other write bits found; inspected {scanned} entries.",
        )
        if acl_count:
            status = "unknown"
            detail += tr(
                f" ACLs auf {acl_count} Objekten gefunden; Rechte nicht ausgewertet.",
                f" ACLs found on {acl_count} entries; ACL rights not evaluated.",
            )
        elif incomplete or not acl_complete:
            status = "unknown"
            if not acl_complete:
                detail += tr(" ACL-Prüfung unvollständig.", " ACL inspection incomplete.")
        else:
            status = "ok"
            detail += tr(" Keine ACLs erkannt.", " No ACLs detected.")
    if incomplete:
        detail += tr(
            f" Prüfung unvollständig (Zugriffsfehler {scan_errors}, Limit erreicht: {'ja' if limit_reached else 'nein'}).",
            f" Scan incomplete (access errors: {scan_errors}, entry limit reached: {'yes' if limit_reached else 'no'}).",
        )
    if not acl_complete and (group_writable or other_writable):
        detail += tr(" ACL-Prüfung unvollständig.", " ACL inspection incomplete.")
    return {
        "id": f"protected_dir:{raw_path}",
        "label": f"{label}: {path}",
        "status": status,
        "detail": detail,
        "recommendation": recommendation if status != "ok" else "",
    }


def collect_startup_inventory(
    startup_directories: list[Path] | None = None,
) -> tuple[dict[str, dict[str, str]], list[str]]:
    directories = startup_directories
    if directories is None:
        directories = [
            Path.home() / "Library" / "LaunchAgents",
            Path("/Library/LaunchAgents"),
            Path("/Library/LaunchDaemons"),
            Path("/System/Library/LaunchAgents"),
            Path("/System/Library/LaunchDaemons"),
        ]
    inventory: dict[str, dict[str, str]] = {}
    errors: list[str] = []

    for directory in directories:
        try:
            paths = sorted(directory.iterdir(), key=lambda item: item.name.casefold())
        except FileNotFoundError:
            continue
        except OSError:
            errors.append(str(directory))
            continue
        for path in paths:
            if path.suffix.casefold() != ".plist":
                continue
            if len(inventory) >= MAX_STARTUP_ITEMS:
                errors.append("startup inventory entry limit reached")
                break
            try:
                file_stat = path.lstat()
                if stat.S_ISLNK(file_stat.st_mode):
                    errors.append(str(path))
                    continue
                if not stat.S_ISREG(file_stat.st_mode):
                    continue
                content = path.read_bytes()
            except OSError:
                errors.append(str(path))
                continue

            label = str(path)
            try:
                plist_data = plistlib.loads(content)
            except (plistlib.InvalidFileException, ValueError, TypeError):
                label = tr(f"Ungültige plist: {path}", f"Invalid plist: {path}")
            else:
                if isinstance(plist_data, dict):
                    configured_label = plist_data.get("Label")
                    if isinstance(configured_label, str) and configured_label.strip():
                        label = f"{configured_label.strip()} ({path})"
            key = f"launchd:{path}"
            inventory[key] = {
                "fingerprint": hashlib.sha256(content).hexdigest(),
                "label": label,
            }

    try:
        result = subprocess.run(
            ["/usr/bin/sfltool", "dumpbtm"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        errors.append("login items unavailable")
    else:
        if result.returncode != 0:
            errors.append("login items unavailable")
        else:
            login_item_entries = 0
            output = result.stdout or ""
            for line in output.splitlines():
                match = re.match(r"^\s*(?:URL|Path):\s*(.*?)\s*$", line, re.IGNORECASE)
                if not match or not match.group(1):
                    continue
                login_item_entries += 1
                value = match.group(1)
                key = f"login:{value}"
                label = value
                inventory.setdefault(
                    key,
                    {
                        "fingerprint": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                        "label": label,
                    },
                )
                if len(inventory) > MAX_STARTUP_ITEMS:
                    errors.append("startup inventory entry limit reached")
                    break
            if output.strip() and not login_item_entries:
                errors.append("login item output format unsupported")

    return inventory, errors


def audit_startup_items(reset_baseline: bool = False) -> SecurityCheck:
    inventory, errors = collect_startup_inventory()
    baseline_key = "startup_item_baseline"
    label = tr("Anmeldeobjekte und LaunchAgents", "Login items and LaunchAgents")
    recommendation = tr(
        "Neue oder geänderte Einträge prüfen; nur nach eigener Prüfung die Baseline mit --reset-startup-baseline neu setzen.",
        "Review new or changed entries; reset the baseline with --reset-startup-baseline only after reviewing them.",
    )

    with _db_session() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (baseline_key,)).fetchone()
        if row is not None and not reset_baseline:
            try:
                saved_baseline = json.loads(row["value"])
            except (TypeError, json.JSONDecodeError):
                saved_baseline = None
            if not isinstance(saved_baseline, dict) or any(
                not isinstance(key, str)
                or not isinstance(value, dict)
                or not isinstance(value.get("fingerprint"), str)
                or not isinstance(value.get("label"), str)
                for key, value in saved_baseline.items()
            ):
                return {
                    "id": "startup_items",
                    "label": label,
                    "status": "unknown",
                    "detail": tr(
                        "Gespeicherte Startobjekt-Baseline ist ungültig und wurde nicht überschrieben.",
                        "Saved startup-item baseline is invalid and was not overwritten.",
                    ),
                    "recommendation": "--reset-startup-baseline",
                }
        else:
            saved_baseline = None

        if errors:
            error_note = tr(
                f"Inventar unvollständig; {len(errors)} Bereich(e) nicht lesbar oder nicht verfügbar.",
                f"Inventory incomplete; {len(errors)} area(s) unreadable or unavailable.",
            )
        else:
            error_note = ""

        if saved_baseline is None or reset_baseline:
            if not errors:
                conn.execute(
                    "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                    (baseline_key, json.dumps(inventory, ensure_ascii=False)),
                )
            sample = ", ".join(sorted(item["label"] for item in inventory.values())[:20])
            if len(inventory) > 20:
                sample += tr(f", +{len(inventory) - 20} weitere", f", +{len(inventory) - 20} more")
            detail = tr(
                f"{len(inventory)} Eintrag/Einträge gefunden. Bestand: {sample or 'keine'}.",
                f"Found {len(inventory)} item(s). Inventory: {sample or 'none'}.",
            )
            if errors:
                detail += f" {error_note}"
                detail += tr(
                    " Baseline nicht gespeichert oder ersetzt.",
                    " Baseline was not saved or replaced.",
                )
            else:
                detail += tr(
                    " Baseline lokal gespeichert; Einträge bitte prüfen.",
                    " Baseline saved locally; review the listed items.",
                )
            return {
                "id": "startup_items",
                "label": label,
                "status": "unknown",
                "detail": detail,
                "recommendation": recommendation,
            }

        previous = saved_baseline
        new_items = sorted(set(inventory) - set(previous))
        removed_items = [] if errors else sorted(set(previous) - set(inventory))
        changed_items = sorted(
            key
            for key in set(inventory) & set(previous)
            if inventory[key]["fingerprint"] != previous[key]["fingerprint"]
        )
        changed_keys = new_items + changed_items + removed_items
        if not errors and not changed_keys:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                (baseline_key, json.dumps(inventory, ensure_ascii=False)),
            )

    if changed_keys:
        status: SecurityStatus = "needs_attention"
        changed_labels = [
            inventory.get(key, previous.get(key, {})).get("label", key)
            for key in changed_keys[:5]
        ]
        detail = tr(
            f"Startobjekt-Inventar geändert: {len(new_items)} neu, {len(changed_items)} geändert, {len(removed_items)} entfernt. "
            f"Beispiele: {', '.join(changed_labels)}.",
            f"Startup inventory changed: {len(new_items)} added, {len(changed_items)} changed, {len(removed_items)} removed. "
            f"Examples: {', '.join(changed_labels)}.",
        )
        if len(changed_keys) > 5:
            detail += tr(f" +{len(changed_keys) - 5} weitere.", f" +{len(changed_keys) - 5} more.")
    elif errors:
        status = "unknown"
        detail = tr(
            f"{len(inventory)} Startobjekt(e) erfasst. {error_note}",
            f"Recorded {len(inventory)} startup item(s). {error_note}",
        )
    else:
        status = "ok"
        detail = tr(
            f"Keine Änderungen am Inventar ({len(inventory)} Eintrag/Einträge).",
            f"No inventory changes ({len(inventory)} item(s)).",
        )
    if errors and changed_keys:
        detail += f" {error_note}"
    return {
        "id": "startup_items",
        "label": label,
        "status": status,
        "detail": detail,
        "recommendation": recommendation if status != "ok" else "",
    }


def run_security_posture_check(
    protected_dirs: list[str] | None = None,
    include_startup_items: bool = False,
    reset_startup_baseline: bool = False,
) -> SecurityAuditReport:
    checked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    check_definitions = (
        (
            "firewall",
            tr("macOS-Firewall", "macOS firewall"),
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
            tr("Firewall aktivieren.", "Enable the firewall."),
        ),
        (
            "filevault",
            "FileVault",
            ["fdesetup", "status"],
            tr("FileVault aktivieren und die Wiederherstellung sicher verwahren.", "Enable FileVault and store its recovery key safely."),
        ),
        (
            "automatic_updates",
            tr("Automatische Update-Prüfung", "Automatic update checks"),
            ["softwareupdate", "--schedule"],
            tr("Automatische Update-Prüfungen aktivieren.", "Enable automatic update checks."),
        ),
    )
    checks: list[SecurityCheck] = []

    if sys.platform != "darwin":
        for check_id, label, _command, recommendation in check_definitions:
            checks.append(
                {
                    "id": check_id,
                    "label": label,
                    "status": "unsupported",
                    "detail": tr(
                        "Diese Prüfung wird derzeit nur unter macOS unterstützt.",
                        "This check is currently supported on macOS only.",
                    ),
                    "recommendation": recommendation,
                }
            )
    else:
        for check_id, label, command, recommendation in check_definitions:
            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as error:
                checks.append(
                    {
                        "id": check_id,
                        "label": label,
                        "status": "unknown",
                        "detail": tr(
                            f"Prüfung konnte nicht ausgeführt werden: {error}",
                            f"Could not run check: {error}",
                        ),
                        "recommendation": recommendation,
                    }
                )
                continue

            stdout = (result.stdout or "").strip()
            stderr = (result.stderr or "").strip()
            if result.returncode != 0:
                detail = stderr or stdout or tr(
                    f"Der Befehl endete mit Exit-Code {result.returncode}.",
                    f"Command exited with status {result.returncode}.",
                )
                checks.append(
                    {
                        "id": check_id,
                        "label": label,
                        "status": "unknown",
                        "detail": detail,
                        "recommendation": recommendation,
                    }
                )
                continue

            normalized = stdout.casefold()
            status: SecurityStatus
            if check_id == "firewall":
                if "firewall is enabled" in normalized or "state = 1" in normalized:
                    status = "ok"
                    detail = tr("Die macOS-Firewall ist aktiviert.", "The macOS firewall is enabled.")
                elif "firewall is disabled" in normalized or "state = 0" in normalized:
                    status = "needs_attention"
                    detail = tr("Die macOS-Firewall ist deaktiviert.", "The macOS firewall is disabled.")
                else:
                    status = "unknown"
                    detail = tr("Der Firewall-Status konnte nicht erkannt werden.", "Could not interpret the firewall status.")
            elif check_id == "filevault":
                if "filevault is on" in normalized:
                    status = "ok"
                    detail = tr("FileVault ist aktiviert.", "FileVault is enabled.")
                elif "filevault is off" in normalized:
                    status = "needs_attention"
                    detail = tr("FileVault ist deaktiviert.", "FileVault is disabled.")
                else:
                    status = "unknown"
                    detail = tr("Der FileVault-Status konnte nicht erkannt werden.", "Could not interpret the FileVault status.")
            else:
                if re.search(r"automatic check is (?:on|enabled)\b", normalized):
                    status = "ok"
                    detail = tr("Automatische Update-Prüfungen sind aktiviert.", "Automatic update checks are enabled.")
                elif re.search(r"automatic check is (?:off|disabled)\b", normalized):
                    status = "needs_attention"
                    detail = tr("Automatische Update-Prüfungen sind deaktiviert.", "Automatic update checks are disabled.")
                else:
                    status = "unknown"
                    detail = tr("Der Status automatischer Update-Prüfungen konnte nicht erkannt werden.", "Could not interpret the automatic update check status.")

            checks.append(
                {
                    "id": check_id,
                    "label": label,
                    "status": status,
                    "detail": detail,
                    "recommendation": recommendation if status != "ok" else "",
                }
            )

    if include_startup_items:
        if sys.platform == "darwin":
            checks.append(audit_startup_items(reset_baseline=reset_startup_baseline))
        else:
            checks.append(
                {
                    "id": "startup_items",
                    "label": tr("Anmeldeobjekte und LaunchAgents", "Login items and LaunchAgents"),
                    "status": "unsupported",
                    "detail": tr(
                        "Diese Startobjekt-Prüfung wird derzeit nur unter macOS unterstützt.",
                        "This startup-item check is currently supported on macOS only.",
                    ),
                    "recommendation": "",
                }
            )

    for protected_dir in protected_dirs or []:
        checks.append(audit_protected_directory(protected_dir))

    statuses: tuple[SecurityStatus, ...] = ("ok", "needs_attention", "unknown", "unsupported")
    summary: dict[SecurityStatus, int] = {
        status: sum(check["status"] == status for check in checks) for status in statuses
    }
    return {
        "checked_at": checked_at,
        "platform": "macOS" if sys.platform == "darwin" else sys.platform,
        "read_only": True,
        "checks": checks,
        "summary": summary,
    }


def security_posture_exit_code(report: SecurityAuditReport) -> int:
    checks = report["checks"]
    if any(check["status"] == "needs_attention" for check in checks):
        return 1
    if any(check["status"] in {"unknown", "unsupported"} for check in checks):
        return 2
    return 0


def print_security_posture_report(report: SecurityAuditReport) -> None:
    labels = {
        "ok": (tr("OK", "OK"), GREEN),
        "needs_attention": (tr("Handlungsbedarf", "Needs attention"), RED),
        "unknown": (tr("Nicht ermittelbar", "Unknown"), GOLD),
        "unsupported": (tr("Nicht unterstützt", "Unsupported"), DIM),
    }
    print(style(tr("SICHERHEITSPRÜFUNG (nur lesend)", "SECURITY AUDIT (read-only)"), CYAN))
    for check in report["checks"]:
        label, color = labels[check["status"]]
        print(f"  {style('•', color)} {check['label']}: {style(label, color)} — {check['detail']}")
        if check["recommendation"] and check["status"] != "ok":
            print(f"    {tr('Empfehlung', 'Recommendation')}: {check['recommendation']}")


# ---------------------------------------------------------------------------
# Modul 2: Dateiänderungs-Tracker (Schneller Metadaten-Cache + SHA-256)
# ---------------------------------------------------------------------------

def _normalize_baseline_entry(value) -> dict[str, int | str] | None:
    """Liest sowohl neue Metadaten-Einträge als auch ältere reine SHA-256-Strings."""
    if isinstance(value, str):
        return {"sha256": value, "size": -1, "mtime_ns": -1}
    if isinstance(value, dict) and isinstance(value.get("sha256"), str):
        return {
            "sha256": value["sha256"],
            "size": int(value.get("size", -1)),
            "mtime_ns": int(value.get("mtime_ns", -1)),
        }
    return None


def _matches_ignore_pattern(name: str, rel: str, patterns: tuple[str, ...] | list[str]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel, pattern):
            return True
    return False


def hash_file(path: Path, capture_text_snapshot: bool = False) -> tuple[str | None, str | None]:
    digest = hashlib.sha256()
    snapshot_bytes = bytearray() if capture_text_snapshot else None
    total_read = 0
    try:
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(65536), b""):
                digest.update(chunk)
                total_read += len(chunk)
                if snapshot_bytes is not None and len(snapshot_bytes) < MAX_TEXT_SNAPSHOT_BYTES:
                    remaining = MAX_TEXT_SNAPSHOT_BYTES - len(snapshot_bytes)
                    snapshot_bytes.extend(chunk[:remaining])
    except OSError:
        return None, None

    text_snapshot = None
    if snapshot_bytes is not None and total_read <= MAX_TEXT_SNAPSHOT_BYTES and b"\x00" not in snapshot_bytes:
        try:
            decoded = snapshot_bytes.decode("utf-8")
            if all(char.isprintable() or char in "\t\r\n" for char in decoded):
                text_snapshot = decoded.replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeDecodeError:
            pass
    return digest.hexdigest(), text_snapshot


def sha256_file(path: Path) -> str | None:
    return hash_file(path)[0]


def scan_folder(
    folder: Path,
    previous: dict[str, dict[str, int | str]] | None = None,
    max_files: int = MAX_FILES,
    ignore_patterns: tuple[str, ...] | list[str] = (),
    progress_callback: Callable[[int], None] | None = None,
    capture_text_snapshots: bool = False,
) -> tuple[dict[str, dict[str, int | str]], bool, dict[str, float | int]]:
    """Scannt einen Ordner; überspringt SHA-256, wenn Größe & mtime_ns unverändert sind."""
    if max_files < 1:
        raise ValueError("max_files must be greater than zero")

    started = time.perf_counter()
    entries: dict[str, dict[str, int | str]] = {}
    truncated = False
    hashed = 0
    cached = 0
    ignored = 0
    unreadable = 0

    def on_walk_error(_error: OSError) -> None:
        nonlocal unreadable
        unreadable += 1

    for root, dirs, files in os.walk(folder, onerror=on_walk_error):
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS)
        root_path = Path(root)
        for name in sorted(files):
            if name in IGNORE_FILES or name.startswith("watchman_export_"):
                continue
            full_path = root_path / name
            rel = str(full_path.relative_to(folder))
            if ignore_patterns and _matches_ignore_pattern(name, rel, ignore_patterns):
                ignored += 1
                continue
            try:
                stat = full_path.stat(follow_symlinks=False)
            except OSError:
                unreadable += 1
                continue
            if not full_path.is_file() or full_path.is_symlink():
                continue

            if len(entries) >= max_files:
                truncated = True
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return entries, truncated, {
                    "hashed": hashed,
                    "cached": cached,
                    "ignored": ignored,
                    "unreadable": unreadable,
                    "elapsed_ms": elapsed_ms,
                }

            prev_entry = previous.get(rel) if previous else None
            needs_snapshot = (
                capture_text_snapshots
                and stat.st_size <= MAX_TEXT_SNAPSHOT_BYTES
                and not (prev_entry and isinstance(prev_entry.get("text_snapshot"), str))
            )
            if (
                prev_entry is not None
                and prev_entry["size"] == stat.st_size
                and prev_entry["mtime_ns"] == stat.st_mtime_ns
                and not needs_snapshot
            ):
                entry: dict[str, int | str] = {
                    "sha256": prev_entry["sha256"],
                    "size": stat.st_size,
                    "mtime_ns": stat.st_mtime_ns,
                }
                if isinstance(prev_entry.get("text_snapshot"), str):
                    entry["text_snapshot"] = prev_entry["text_snapshot"]
                entries[rel] = entry
                cached += 1
                if progress_callback is not None:
                    progress_callback(len(entries))
            else:
                digest, text_snapshot = hash_file(
                    full_path,
                    capture_text_snapshot=capture_text_snapshots
                    and stat.st_size <= MAX_TEXT_SNAPSHOT_BYTES,
                )
                if digest is None:
                    unreadable += 1
                    continue
                entry = {
                    "sha256": digest,
                    "size": stat.st_size,
                    "mtime_ns": stat.st_mtime_ns,
                }
                if text_snapshot is not None:
                    entry["text_snapshot"] = text_snapshot
                entries[rel] = entry
                hashed += 1
                if progress_callback is not None:
                    progress_callback(len(entries))

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return entries, truncated, {
        "hashed": hashed,
        "cached": cached,
        "ignored": ignored,
        "unreadable": unreadable,
        "elapsed_ms": elapsed_ms,
    }


def play_file_list_sweep(skipped_count: int) -> None:
    if not sys.stdout.isatty():
        return
    width = 32
    try:
        sys.stdout.write("\033[?25l")
        for position in range(width):
            sweep = " " * position + style("◆", CYAN) + " " * (width - position - 1)
            sys.stdout.write(f"\r  {style(tr('DATEI-SWEEP', 'FILE SWEEP'), BLUE)}  {sweep}")
            sys.stdout.flush()
            time.sleep(0.025)
        sys.stdout.write(
            "\r\033[2K"
            + style(
                tr(
                    f"  ✦ {skipped_count} Dateieinträge übersprungen",
                    f"  ✦ {skipped_count} file entries skipped",
                ),
                GREEN,
            )
            + "\n"
        )
        sys.stdout.flush()
    finally:
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()


def make_file_scan_progress() -> Callable[[int], None]:
    started_at = time.monotonic()
    last_frame = -1

    def update(scanned: int) -> None:
        nonlocal last_frame
        if not sys.stdout.isatty():
            return
        elapsed = time.monotonic() - started_at
        if elapsed < 0.35:
            return
        frame = int(elapsed / 0.08)
        if frame == last_frame:
            return
        last_frame = frame
        flame = "".join(
            style(
                FIRE_GLYPHS[1 + ((frame + offset) % (len(FIRE_GLYPHS) - 1))],
                _fire_ansi((frame + offset) % len(FIRE_PALETTE)),
            )
            for offset in range(5)
        )
        message = tr("Dateisuche läuft", "Scanning files")
        sys.stdout.write(f"\r\033[2K  {flame}  {message} · {scanned}")
        sys.stdout.flush()

    return update


def format_file_change_details(
    meta: dict[str, int | str],
    path: Path,
    previous: dict[str, int | str] | None = None,
) -> str:
    def format_size(value: int) -> str:
        if value < 0:
            return tr("unbekannt", "unknown")
        if value < 1024:
            return f"{value} B"
        if value < 1024 * 1024:
            return f"{value / 1024:.1f} KiB"
        return f"{value / (1024 * 1024):.1f} MiB"

    size = int(meta.get("size", -1))
    old_size = int(previous.get("size", -1)) if previous else size
    size_label = (
        f"{format_size(old_size)} -> {format_size(size)}"
        if previous is not None and old_size != size
        else format_size(size)
    )

    mtime_ns = int(meta.get("mtime_ns", -1))
    old_mtime_ns = int(previous.get("mtime_ns", -1)) if previous else mtime_ns
    date_fmt = "%d.%m.%Y %H:%M:%S" if _LANG == "de" else "%Y-%m-%d %H:%M:%S"

    def format_time(value: int) -> str:
        if value < 0:
            return tr("unbekannt", "unknown")
        return datetime.fromtimestamp(value / 1_000_000_000).strftime(date_fmt)

    mtime_label = (
        f"{format_time(old_mtime_ns)} -> {format_time(mtime_ns)}"
        if previous is not None and old_mtime_ns != mtime_ns
        else format_time(mtime_ns)
    )

    labels = [tr("ausführbar", "executable")] if path.suffix.lower() in {
        ".app", ".command", ".dylib", ".exe", ".js", ".py", ".sh", ".so",
    } or os.access(path, os.X_OK) else []
    path_parts = {part.lower() for part in path.parts}
    if path_parts.intersection({"launchagents", "launchdaemons", "startup", "autostart"}):
        labels.append(tr("Autostart-Pfad", "startup path"))
    tags = f" · [{' · '.join(labels)}]" if labels else ""
    return tr(f"Größe {size_label} · geändert {mtime_label}", f"size {size_label} · modified {mtime_label}") + tags


def print_text_diff(previous: dict[str, int | str], current: dict[str, int | str], path: str) -> None:
    old_text = previous.get("text_snapshot")
    new_text = current.get("text_snapshot")
    if not isinstance(old_text, str) or not isinstance(new_text, str):
        print(style(f"    {tr('Text-Diff nicht verfügbar (Snapshot fehlt oder Datei nicht als UTF-8-Text erkannt).', 'Text diff unavailable (snapshot missing or file is not recognized as UTF-8 text).')}", DIM))
        return
    lines = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=f"{path} (previous)",
            tofile=f"{path} (current)",
            n=2,
            lineterm="",
        )
    )
    if not lines:
        return
    if len(lines) > MAX_TEXT_DIFF_LINES:
        lines = lines[: MAX_TEXT_DIFF_LINES - 1]
        lines.append("...")
    for line in lines:
        print(f"    {line}")


def run_file_check(
    folder: Path,
    reset: bool = False,
    max_files: int = MAX_FILES,
    ignore_patterns: tuple[str, ...] | list[str] = (),
    quiet: bool = False,
    skip_large_file_list: Callable[[int], bool] | None = None,
    scan_progress: Callable[[int], None] | None = None,
    show_text_diffs: bool = False,
) -> tuple[int, int, bool]:
    """Führt den Datei-Check aus. Rückgabe: (geprüfte Dateien, Änderungen gesamt)."""
    if not quiet:
        print(style(tr("╭─ DATEIÄNDERUNGS-TRACKER ─────────────────────────────", "╭─ FILE INTEGRITY TRACKER ─────────────────────────────"), CYAN))
        print(f"{style('│', CYAN)} {tr('Ordner', 'Folder')}: {style(str(folder), BOLD)}")
        if ignore_patterns:
            print(f"{style('│', CYAN)} {style(tr('Ignoriert', 'Ignored') + ': ' + ', '.join(ignore_patterns), DIM)}")
        print(style("╰──────────────────────────────────────────────────────", CYAN))

    if not folder.exists() or not folder.is_dir():
        print(style(tr(f"  Fehler: Ordner '{folder}' existiert nicht.", f"  Error: Folder '{folder}' does not exist.") + "\n", RED))
        folder_key = str(folder.resolve())
        scan_status = record_file_scan_status(folder_key, 0, 1, False, False)
        record_event(
            "files",
            "warn",
            tr(
                f"Überwachter Ordner nicht verfügbar ({folder}): letzter vollständiger Scan {scan_status['last_success_at'] or 'nie'}",
                f"Watched folder unavailable ({folder}): last complete scan {scan_status['last_success_at'] or 'never'}",
            ),
            event_key=f"file:scan-incomplete:{folder_key}:missing",
        )
        return (0, 0, True)

    folder_key = str(folder.resolve())
    previous = None if reset else load_folder_baseline(folder_key)

    try:
        current, truncated, stats = scan_folder(
            folder,
            previous=previous,
            max_files=max_files,
            ignore_patterns=ignore_patterns,
            progress_callback=scan_progress,
            capture_text_snapshots=show_text_diffs,
        )
    finally:
        if scan_progress is not None and sys.stdout.isatty():
            sys.stdout.write("\r\033[2K")
            sys.stdout.flush()
    unreadable = int(stats["unreadable"])
    incomplete = truncated or unreadable > 0
    scan_status = record_file_scan_status(
        folder_key,
        len(current),
        unreadable,
        truncated,
        not incomplete,
    )
    if truncated:
        print(style(tr(f"  Hinweis: Begrenzt auf die ersten {max_files} Dateien.", f"  Note: Limited to the first {max_files} files."), GOLD))
    if unreadable:
        print(style(tr(f"  Hinweis: {unreadable} Datei(en) oder Ordner konnten nicht gelesen werden.", f"  Note: {unreadable} file(s) or folders could not be read."), GOLD))
    if not quiet:
        status_label = tr("vollständig", "complete") if not incomplete else tr("unvollständig", "incomplete")
        previous_success = scan_status["last_success_at"] or tr("nie", "never")
        print(
            style(
                tr(
                    f"  Abdeckung: {status_label} · {len(current)} erfasst · letzter vollständiger Scan {previous_success}",
                    f"  Coverage: {status_label} · {len(current)} tracked · last complete scan {previous_success}",
                ),
                DIM if not incomplete else GOLD,
            )
        )

    ignored_note = (
        f" · {stats['ignored']} {tr('ignoriert', 'ignored')}" if stats["ignored"] else ""
    )
    if not quiet:
        print(
            style(
                tr(
                    f"  Tempo: {stats['cached']} per Cache, {stats['hashed']} neu gehasht{ignored_note} ({stats['elapsed_ms']:.1f} ms)",
                    f"  Speed: {stats['cached']} cached, {stats['hashed']} hashed{ignored_note} ({stats['elapsed_ms']:.1f} ms)",
                ),
                DIM,
            )
        )

    if incomplete:
        reason = f"{int(truncated)}:{unreadable}"
        record_event(
            "files",
            "warn",
            tr(
                f"Datei-Scan unvollständig ({folder.name}: {len(current)} erfasst, {unreadable} unlesbar, Limit erreicht: {'ja' if truncated else 'nein'})",
                f"Incomplete file scan ({folder.name}: {len(current)} tracked, {unreadable} unreadable, limit reached: {'yes' if truncated else 'no'})",
            ),
            event_key=f"file:scan-incomplete:{folder_key}:{reason}",
        )
        print(
            style(
                tr(
                    "  Scan unvollständig; Vergleichsstand und Löschalarme bleiben unverändert.",
                    "  Scan incomplete; baseline and deletion alerts were left unchanged.",
                )
                + "\n",
                GOLD,
            )
        )
        return (len(current), 0, True)

    if previous is None:
        clear_event_keys(f"file:{folder_key}:")
        save_folder_baseline(folder_key, current)
        if not quiet:
            print(f"  {style('✓', GREEN)} {tr(f'Vergleichsstand erstellt: {len(current)} Datei(en) erfasst.', f'Baseline created: {len(current)} file(s) tracked.')}")
        record_event("files", "info", tr(f"Datei-Basis erstellt ({folder.name}: {len(current)} Dateien)", f"File baseline created ({folder.name}: {len(current)} files)"))
        if not quiet:
            print(style(f"  {tr('Gespeichert in', 'Saved to')}: {DB_FILE.name}\n", DIM))
        return (len(current), 0, False)

    modified = sorted(
        path for path in current if path in previous and current[path]["sha256"] != previous[path]["sha256"]
    )
    added = sorted(path for path in current if path not in previous)
    deleted = sorted(path for path in previous if path not in current)
    changes = len(modified) + len(added) + len(deleted)
    if show_text_diffs:
        update_folder_text_snapshots(folder_key, current)
    skip_details = False
    new_file_alerts = 0
    if not quiet and skip_large_file_list is not None and changes >= FILE_LIST_SKIP_THRESHOLD:
        skip_details = skip_large_file_list(changes)

    active_file_keys = (
        {f"file:{folder_key}:mod:{p}:{str(current[p]['sha256'])[:8]}" for p in modified}
        | {f"file:{folder_key}:add:{p}" for p in added}
        | {f"file:{folder_key}:del:{p}" for p in deleted}
    )
    clear_event_keys_except(f"file:{folder_key}:", active_file_keys)

    if changes == 0:
        if not quiet:
            print(f"  {style('✓', GREEN)} {tr(f'Keine Änderungen – alle {len(current)} Datei(en) sind unverändert.', f'No changes – all {len(current)} file(s) are unchanged.')}")
            print(style(f"  {tr('Vergleichsstand', 'Baseline')}: {DB_FILE.name}\n", DIM))
    else:
        if skip_details:
            print(
                style(
                    tr(
                        f"  {changes} Änderungen: {len(modified)} geändert, {len(added)} neu, {len(deleted)} gelöscht.",
                        f"  {changes} changes: {len(modified)} modified, {len(added)} added, {len(deleted)} deleted.",
                    ),
                    GOLD,
                )
            )
            play_file_list_sweep(changes)
        for path in modified:
            if not skip_details:
                print(
                    f"  {style('┃', RED)} {style(tr('[GEÄNDERT!]', '[MODIFIED!]'), RED)} {path} "
                    f"· {format_file_change_details(current[path], folder / path, previous[path])}"
                )
                if show_text_diffs:
                    print_text_diff(previous[path], current[path], path)
            if record_event(
                "files",
                "alert",
                tr(f"Datei geändert ({folder.name}): {path}", f"File modified ({folder.name}): {path}"),
                event_key=f"file:{folder_key}:mod:{path}:{str(current[path]['sha256'])[:8]}",
                notify=False,
            ):
                new_file_alerts += 1
        for path in added:
            if not skip_details:
                print(
                    f"  {style('┃', GOLD)} {style(tr('[NEU]      ', '[NEW]      '), GOLD)} {path} "
                    f"· {format_file_change_details(current[path], folder / path)}"
                )
            if record_event(
                "files",
                "warn",
                tr(f"Neue Datei ({folder.name}): {path}", f"New file ({folder.name}): {path}"),
                event_key=f"file:{folder_key}:add:{path}",
                notify=False,
            ):
                new_file_alerts += 1
        for path in deleted:
            if not skip_details:
                print(
                    f"  {style('┃', GOLD)} {style(tr('[GELÖSCHT] ', '[DELETED]  '), GOLD)} {path} "
                    f"· {format_file_change_details(previous[path], folder / path)}"
                )
            if record_event(
                "files",
                "warn",
                tr(f"Datei gelöscht ({folder.name}): {path}", f"File deleted ({folder.name}): {path}"),
                event_key=f"file:{folder_key}:del:{path}",
                notify=False,
            ):
                new_file_alerts += 1
        if skip_details:
            print(style(tr("  Dateiliste übersprungen; Details bleiben im Verlauf verfügbar.", "  File list skipped; details remain available in History."), DIM))
        print(style(tr(f"  Hinweis: Änderungen bleiben markiert bis [X] Basis neu setzen ({DB_FILE.name}).", f"  Note: Changes stay flagged until [X] Reset baseline ({DB_FILE.name}).") + "\n", DIM))

    if new_file_alerts:
        send_notification(
            tr("Watchman Dateiänderungen", "Watchman file changes"),
            tr(
                f"{new_file_alerts} neue Dateiänderung(en) in {folder.name}; Details stehen im Verlauf.",
                f"{new_file_alerts} new file change(s) in {folder.name}; see History for details.",
            ),
        )

    return (len(current), changes, False)


def run_file_checks(
    folders: list[Path],
    reset: bool = False,
    max_files: int = MAX_FILES,
    ignore_patterns: tuple[str, ...] | list[str] = (),
    quiet: bool = False,
    skip_large_file_list: Callable[[int], bool] | None = None,
    scan_progress: Callable[[int], None] | None = None,
    show_text_diffs: bool = False,
) -> tuple[int, int, bool]:
    """Prüft alle überwachten Ordner nacheinander."""
    total_files = 0
    total_changes = 0
    incomplete = False
    for folder in folders:
        files_count, changes_count, folder_incomplete = run_file_check(
            folder,
            reset=reset,
            max_files=max_files,
            ignore_patterns=ignore_patterns,
            quiet=quiet,
            skip_large_file_list=skip_large_file_list,
            scan_progress=scan_progress,
            show_text_diffs=show_text_diffs,
        )
        total_files += files_count
        total_changes += changes_count
        incomplete = incomplete or folder_incomplete
    return (total_files, total_changes, incomplete)


def format_watch_dirs_summary(folders: list[Path]) -> str:
    if not folders:
        return tr("keiner", "none")
    if len(folders) == 1:
        return folders[0].name or str(folders[0])
    names = ", ".join(p.name or str(p) for p in folders[:3])
    suffix = f", +{len(folders) - 3}" if len(folders) > 3 else ""
    return f"{len(folders)} {tr('Ordner', 'folders')} ({names}{suffix})"


# ---------------------------------------------------------------------------
# Interaktive Bildschirme (Multi-Page TUI mit Tab-Navigation & DE/EN)
# ---------------------------------------------------------------------------

NAV_PAGES: tuple[tuple[str, str, str, str], ...] = (
    ("1", "network", "Netz", "Net"),
    ("2", "files", "Dateien", "Files"),
    ("3", "full", "Komplett", "Full"),
    ("4", "live", "Live", "Live"),
    ("5", "settings", "Setup", "Setup"),
    ("6", "history", "Verlauf", "History"),
)
PAGE_ORDER: tuple[str, ...] = tuple(page_id for _, page_id, _, _ in NAV_PAGES)
KEY_TO_PAGE: dict[str, str] = {key: page_id for key, page_id, _, _ in NAV_PAGES}
KEY_TO_PAGE.update({"0": "quit", "q": "quit", "m": "menu"})


def cycle_page(current: str, step: int) -> str:
    if current not in PAGE_ORDER:
        return PAGE_ORDER[0]
    idx = (PAGE_ORDER.index(current) + step) % len(PAGE_ORDER)
    return PAGE_ORDER[idx]


def decode_arrow_sequence(prefix: str, sequence: str) -> str | None:
    if prefix not in ("[", "O") or not sequence:
        return None
    return {
        "A": "up",
        "B": "down",
        "C": "right",
        "D": "left",
    }.get(sequence[-1])


def read_key(timeout: float | None = None) -> str | None:
    """Liest eine einzelne Taste (inkl. Pfeiltasten ←/→/↑/↓), optional mit Timeout."""
    if not sys.stdin.isatty() or termios is None or tty is None:
        if timeout is not None:
            time.sleep(timeout)
            return None
        try:
            return input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            return "quit"

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setraw(fd, termios.TCSANOW)
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            return None
        ch = os.read(fd, 1).decode("utf-8", errors="ignore")
        if ch in ("\x03", "\x04"):  # Strg+C / Strg+D
            return "ctrl_c"
        if ch in ("\r", "\n"):
            return "enter"
        if ch == "\x1b":
            # Pfeiltasten & andere Escape-Sequenzen sauber lesen, ohne versehentlich ins Menü zu springen
            if select.select([fd], [], [], 0.15)[0]:
                seq = os.read(fd, 1).decode("utf-8", errors="ignore")
                if seq in ("[", "O"):
                    rest = ""
                    while select.select([fd], [], [], 0.1)[0]:
                        nxt = os.read(fd, 1).decode("utf-8", errors="ignore")
                        rest += nxt
                        if "@" <= nxt <= "~":
                            break
                    return decode_arrow_sequence(seq, rest)
                return None
            return "esc"
        return ch.lower()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def language_select_screen() -> str | None:
    """Schön formatiertes Start-Menü zur Sprachauswahl (DE / EN)."""
    options = (
        ("de", "Deutsch", "Heimnetz- & Dateiänderungs-Wächter"),
        ("en", "English", "Home Network & File Integrity Watcher"),
    )
    selected = 0 if _LANG == "de" else 1
    amber = "\033[1;38;5;208m"
    flame = "\033[1;38;5;214m"
    gold = "\033[1;38;5;226m"

    while True:
        clear_screen()
        print()
        print(f"  {style('╔══════════════════════════════════════════════════════════════╗', amber)}")
        print(f"  {style('║', amber)}  {style('✦', gold)}  {style('W A T C H M A N', flame)}  {style('·', DIM)}  {style('SPRACHE  /  LANGUAGE', BOLD + CYAN)}                 {style('║', amber)}")
        print(f"  {style('║', amber)}     {style('Choose your interface language · Wähle deine Sprache', DIM)}     {style('║', amber)}")
        print(f"  {style('╚══════════════════════════════════════════════════════════════╝', amber)}")
        print()
        print(f"  {style('╭──────────────────────────────────────────────────────────────╮', CYAN)}")
        print(f"  {style('│', CYAN)}                                                              {style('│', CYAN)}")
        for idx, (code, label, desc) in enumerate(options):
            active = idx == selected
            if active:
                pointer = style("▸", gold)
                badge = style(f"[{idx + 1}]", flame)
                title = style(f"{label:<9}", BOLD + gold)
                sub = style(desc, CYAN)
                line_text = f"   {pointer} {badge} {title} ·  {sub}"
                pad_len = max(0, 62 - len(f"   ▸ [{idx + 1}] {label:<9} ·  {desc}"))
            else:
                badge = style(f"[{idx + 1}]", DIM)
                title = style(f"{label:<9}", DIM)
                sub = style(desc, DIM)
                line_text = f"     {badge} {title} ·  {sub}"
                pad_len = max(0, 62 - len(f"     [{idx + 1}] {label:<9} ·  {desc}"))
            print(f"  {style('│', CYAN)}{line_text}{' ' * pad_len}{style('│', CYAN)}")
        print(f"  {style('│', CYAN)}                                                              {style('│', CYAN)}")
        print(f"  {style('╰──────────────────────────────────────────────────────────────╯', CYAN)}")
        print()
        print(f"  {style('↑/↓', amber)} {style('Auswählen / Select', DIM)}   {style('[1/2]', amber)} {style('Direkt / Direct', DIM)}   {style('[Enter]', GREEN)} {style('Start', DIM)}   {style('[0/Q]', DIM)} {style('Exit', DIM)}")

        key = read_key()
        if key in ("ctrl_c", "0", "q"):
            return None
        if key == "1":
            return "de"
        if key == "2":
            return "en"
        if key in ("up", "left"):
            selected = (selected - 1) % len(options)
        elif key in ("down", "right"):
            selected = (selected + 1) % len(options)
        elif key == "enter":
            return options[selected][0]


def draw_nav_bar(active_page: str) -> None:
    """Zeigt oben auf jeder Seite eine kompakte, 80-Spalten-taugliche Navigationsleiste."""
    tabs: list[str] = []
    for key, page_id, label_de, label_en in NAV_PAGES:
        text = f"[{key}]{tr(label_de, label_en)}"
        if page_id == active_page:
            tabs.append(style(f"▸{text}", "\033[1;38;5;208m"))
        else:
            tabs.append(style(text, DIM))
    menu_label = tr("[M]Menü", "[M]Menu")
    exit_label = tr("[0]Ende", "[0]Exit")
    tabs.append(style(menu_label, "\033[1;38;5;208m") if active_page == "menu" else style(menu_label, DIM))
    tabs.append(style(exit_label, DIM))
    bar = style("│", DIM).join(tabs)
    print(f"  {bar}")
    print(style("  " + "─" * 76, DIM))
    print()


def resolve_nav_key(key: str | None, current_page: str) -> str | None:
    if key is None:
        return None
    if key in ("right",):
        return cycle_page(current_page, 1)
    if key in ("left",):
        return cycle_page(current_page, -1)
    if key == "esc":
        return "menu"
    return KEY_TO_PAGE.get(key)


def list_child_directories(folder: Path) -> tuple[list[Path], str | None]:
    try:
        directories = [entry for entry in folder.iterdir() if entry.is_dir()]
    except OSError as error:
        return [], str(error)
    return sorted(directories, key=lambda entry: entry.name.casefold()), None


def browse_for_folder(start_dir: Path | None = None, nav_page: str = "files") -> Path | None:
    current = (start_dir or Path.home()).expanduser().resolve()
    selected_index = 0
    visible_rows = 14
    while True:
        directories, error = list_child_directories(current)
        if directories:
            selected_index = min(selected_index, len(directories) - 1)
        else:
            selected_index = 0

        clear_screen()
        draw_nav_bar(nav_page)
        draw_header(tr("DATEIBROWSER", "FILE BROWSER"), tr("Ordner auswählen", "Select a folder"))
        print(f"  {style(tr('Aktueller Ordner', 'Current folder') + ':', DIM)} {current}")
        if error:
            print(style(tr(f"  Ordner kann nicht gelesen werden: {error}", f"  Cannot read folder: {error}"), RED))
        elif not directories:
            print(style(f"  {tr('Keine Unterordner vorhanden.', 'No subfolders found.')}", DIM))
        else:
            visible_start = max(
                0,
                min(
                    selected_index - visible_rows // 2,
                    len(directories) - visible_rows,
                ),
            )
            visible = directories[visible_start : visible_start + visible_rows]
            for offset, directory in enumerate(visible):
                index = visible_start + offset
                pointer = style("▸", CYAN) if index == selected_index else " "
                print(f"  {pointer} {directory.name}/")
            if len(directories) > visible_rows:
                print(
                    style(
                        tr(
                            f"  Ordner {visible_start + 1}–{visible_start + len(visible)} von {len(directories)}",
                            f"  Folders {visible_start + 1}–{visible_start + len(visible)} of {len(directories)}",
                        ),
                        DIM,
                    )
                )

        print()
        print(
            f"  {style('[↑/↓]', CYAN)} {tr('Auswahl', 'Select')}   "
            f"  {style('[→/Enter]', CYAN)} {tr('Öffnen', 'Open')}   "
            f"{style('[P]', GOLD)} {tr('Übergeordnet', 'Parent')}   "
            f"{style('[A]', GREEN)} {tr('Diesen Ordner hinzufügen', 'Add this folder')}   "
            f"{style('[Q]', DIM)} {tr('Abbrechen', 'Cancel')}"
        )
        key = read_key()
        if key in ("ctrl_c", "esc", "q", "0"):
            return None
        if key == "a":
            return current if current.is_dir() else None
        if key in ("p", "left", "backspace"):
            current = current.parent
            selected_index = 0
        elif key == "up" and directories:
            selected_index = (selected_index - 1) % len(directories)
        elif key == "down" and directories:
            selected_index = (selected_index + 1) % len(directories)
        elif key in ("enter", "right") and directories:
            current = directories[selected_index]
            selected_index = 0


def prompt_watch_dirs(state: dict) -> None:
    """Verwaltet die Liste mehrerer überwachter Ordner."""
    while True:
        folders: list[Path] = state["watch_dirs"]
        clear_screen()
        draw_nav_bar("files")
        draw_header(tr("ÜBERWACHTE ORDNER", "WATCHED FOLDERS"), tr(f"{len(folders)} Ordner aktiv", f"{len(folders)} folder(s) active"))
        for idx, folder in enumerate(folders, start=1):
            exists = style("OK", GREEN) if folder.is_dir() else style(tr("FEHLT", "MISSING"), RED)
            print(f"  {style(f'[{idx}]', CYAN)} {folder}  {style(f'({exists})', DIM)}")
        print()
        print(
            f"  {style('[+]', GREEN)} {tr('Ordner hinzufügen', 'Add folder')}   "
            f"{style('[-]', GOLD)} {tr('Ordner entfernen', 'Remove folder')}   "
            f"{style('[E]', CYAN)} {tr('Liste ersetzen', 'Replace list')}   "
            f"{style('[Enter]', DIM)} {tr('Zurück', 'Back')}"
        )
        key = read_key()
        if key in ("ctrl_c", "enter", "esc", "0", "q"):
            return
        if key == "+":
            candidate = browse_for_folder(nav_page="files")
            if candidate is not None and candidate not in folders:
                folders.append(candidate)
                record_event("files", "info", tr(f"Ordner hinzugefügt: {candidate}", f"Folder added: {candidate}"))
        elif key == "-":
            if len(folders) <= 1:
                print(style(tr("\n  Mindestens ein überwachter Ordner muss bleiben.", "\n  At least one watched folder must remain."), GOLD))
                wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
                continue
            try:
                raw = input(style(tr("\n  ╰─▸ Nummer zum Entfernen (leer = abbrechen): ", "\n  ╰─▸ Number to remove (blank = cancel): "), CYAN)).strip()
            except (EOFError, KeyboardInterrupt):
                return
            if raw:
                try:
                    idx = int(raw) - 1
                    if 0 <= idx < len(folders):
                        removed = folders.pop(idx)
                        record_event("files", "info", tr(f"Ordner entfernt: {removed}", f"Folder removed: {removed}"))
                    else:
                        print(style(tr("  Nummer außerhalb der Liste.", "  Number out of range."), GOLD))
                        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
                except ValueError:
                    print(style(tr("  Bitte eine gültige Nummer eingeben.", "  Please enter a valid number."), GOLD))
                    wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
        elif key == "e":
            candidate = browse_for_folder(nav_page="files")
            if candidate is not None:
                state["watch_dirs"] = [candidate]


def prompt_protected_dirs(state: dict) -> None:
    folders: list[Path] = state.setdefault("protected_dirs", [])
    while True:
        clear_screen()
        draw_nav_bar("settings")
        draw_header(tr("GESCHÜTZTE ORDNER", "PROTECTED FOLDERS"), tr("Nur lesende Rechteprüfung", "Read-only permission audit"))
        for idx, folder in enumerate(folders, start=1):
            exists = style("OK", GREEN) if folder.is_dir() else style(tr("FEHLT", "MISSING"), RED)
            print(f"  {style(f'[{idx}]', CYAN)} {folder}  {style(f'({exists})', DIM)}")
        print()
        print(
            f"  {style('[+]', GREEN)} {tr('Ordner hinzufügen', 'Add folder')}   "
            f"{style('[-]', GOLD)} {tr('Ordner entfernen', 'Remove folder')}   "
            f"{style('[Enter]', DIM)} {tr('Zurück', 'Back')}"
        )
        key = read_key()
        if key in ("ctrl_c", "enter", "esc", "q", "0"):
            return
        if key == "+":
            candidate = browse_for_folder(nav_page="settings")
            if candidate is not None and candidate not in folders:
                folders.append(candidate)
        elif key == "-":
            try:
                raw = input(
                    style(
                        tr("\n  ╰─▸ Nummer zum Entfernen (leer = abbrechen): ", "\n  ╰─▸ Number to remove (blank = cancel): "),
                        CYAN,
                    )
                ).strip()
            except (EOFError, KeyboardInterrupt):
                return
            if raw:
                try:
                    index = int(raw) - 1
                except ValueError:
                    index = -1
                if 0 <= index < len(folders):
                    folders.pop(index)
                else:
                    print(style(tr("  Bitte eine gültige Nummer eingeben.", "  Enter a valid number."), GOLD))
                    wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))


def format_network_target(state: dict) -> str:
    mode = state.get("network_target_mode", "auto")
    value = state.get("network_target_value", "")
    if mode == "interface":
        return tr(f"Interface: {value}", f"Interface: {value}")
    if mode == "subnet":
        return tr(f"CIDR: {value}", f"CIDR: {value}")
    return tr("Automatisch (Standardroute)", "Automatic (default route)")


def prompt_network_target(state: dict) -> None:
    print(style(f"\n  {tr('Aktuelle Auswahl', 'Current target')}: {format_network_target(state)}", DIM))
    try:
        choice = input(
            style(
                tr(
                    "  ╰─▸ Ziel: [1] Automatisch, [2] Interface, [3] IPv4-CIDR (leer = abbrechen): ",
                    "  ╰─▸ Target: [1] Automatic, [2] Interface, [3] IPv4 CIDR (blank = cancel): ",
                ),
                CYAN,
            )
        ).strip()
    except (EOFError, KeyboardInterrupt):
        return

    if choice == "1":
        state["network_target_mode"] = "auto"
        state["network_target_value"] = ""
        return
    if choice == "2":
        try:
            interface_name = input(
                style(
                    tr("  ╰─▸ Interface-Name (leer = abbrechen): ", "  ╰─▸ Interface name (blank = cancel): "),
                    CYAN,
                )
            ).strip()
        except (EOFError, KeyboardInterrupt):
            return
        if not interface_name:
            return
        if not detect_named_interface(interface_name):
            print(
                style(
                    tr(
                        f"  Keine nutzbare IPv4-Adresse auf {interface_name!r} gefunden.",
                        f"  No usable IPv4 address found on {interface_name!r}.",
                    ),
                    GOLD,
                )
            )
            wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
            return
        state["network_target_mode"] = "interface"
        state["network_target_value"] = interface_name
        state["ping_subnet"] = True
        return
    if choice == "3":
        try:
            raw_subnet = input(
                style(
                    tr("  ╰─▸ IPv4-CIDR (z. B. 192.168.1.0/24): ", "  ╰─▸ IPv4 CIDR (e.g. 192.168.1.0/24): "),
                    CYAN,
                )
            ).strip()
        except (EOFError, KeyboardInterrupt):
            return
        interface = _parse_ipv4_interface(raw_subnet)
        if not interface:
            print(style(tr("  Bitte ein gültiges IPv4-CIDR eingeben.", "  Enter a valid IPv4 CIDR."), GOLD))
            wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
            return
        state["network_target_mode"] = "subnet"
        state["network_target_value"] = str(interface)
        state["ping_subnet"] = True
        return

    if choice:
        print(style(tr("  Bitte 1, 2 oder 3 wählen.", "  Choose 1, 2, or 3."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))


def prompt_interval(state: dict) -> None:
    try:
        raw = input(style(tr("\n  ╰─▸ Netzwerkintervall in Sekunden (min. 5): ", "\n  ╰─▸ Network interval in seconds (min. 5): "), CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return
    if not raw:
        return
    try:
        value = int(raw)
    except ValueError:
        print(style(tr("  Bitte eine gültige Zahl eingeben.", "  Please enter a valid number."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
        return
    if value >= 5:
        state["interval"] = value
    else:
        print(style(tr("  Bitte mindestens 5 Sekunden eingeben.", "  Please enter at least 5 seconds."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))


def parse_ignore_patterns(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def prompt_ignore_patterns(state: dict) -> None:
    current = ", ".join(state["ignore_patterns"]) or tr("keine", "none")
    print(style(tr(f"\n  Aktuelle Ignorier-Muster: {current}", f"\n  Current ignore patterns: {current}"), DIM))
    try:
        raw = input(style(tr("  ╰─▸ Muster kommagetrennt (z. B. *.log, *.tmp; 'leer' = löschen): ", "  ╰─▸ Comma-separated patterns (e.g. *.log, *.tmp; 'clear' = remove): "), CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return
    if not raw:
        return
    if raw.lower() in ("leer", "clear", "none"):
        state["ignore_patterns"] = []
    else:
        state["ignore_patterns"] = parse_ignore_patterns(raw)


def prompt_max_files(state: dict) -> None:
    try:
        raw = input(style(tr(f"\n  ╰─▸ Datei-Limit (aktuell {state['max_files']}, min. 10): ", f"\n  ╰─▸ File limit (current {state['max_files']}, min. 10): "), CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return
    if not raw:
        return
    try:
        value = int(raw)
    except ValueError:
        print(style(tr("  Bitte eine gültige Zahl eingeben.", "  Please enter a valid number."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
        return
    if value >= 10:
        state["max_files"] = value
    else:
        print(style(tr("  Bitte mindestens 10 eingeben.", "  Please enter at least 10."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))


def prompt_accept_current_integrity() -> None:
    prompt = tr(
        "Aktuellen Datenbank- und Baseline-Zustand als vertrauenswürdig markieren? (j/N): ",
        "Mark the current database and baseline state as trusted? (y/N): ",
    )
    try:
        answer = input(style(prompt, GOLD)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    accepted = answer in (("j", "ja") if _LANG == "de" else ("y", "yes"))
    if not accepted:
        return
    update_baseline_integrity_seal(accept_current=True)
    record_event(
        "integrity",
        "info",
        tr("Lokales Integritätssiegel für den aktuellen Zustand neu gesetzt.", "Local integrity seal reset for the current state."),
        notify=False,
    )


def print_page_footer(actions: str) -> None:
    print(style("  " + "─" * 76, DIM))
    print(f"  {actions}")
    print(style(tr("  Wechseln: [1-6] · [←/→] vorherige/nächste Seite · [M] Menü · [0] Ende", "  Switch: [1-6] · [←/→] prev/next page · [M] Menu · [0] Exit"), DIM))


def prompt_skip_file_list(changes: int) -> bool:
    print()
    print(
        style(
            tr(
                f"  Viele Änderungen erkannt ({changes}).",
                f"  Many changes detected ({changes}).",
            ),
            GOLD,
        )
    )
    print(
        f"  {style('[S]', CYAN)} {tr('Sweep: Dateiliste überspringen', 'Sweep: skip file list')}   "
        f"{style('[Enter]', GREEN)} {tr('Dateiliste anzeigen', 'Show file list')}"
    )
    return read_key() == "s"


def prompt_device_alias(current_devices: dict[str, dict[str, str]]) -> None:
    """Ermöglicht das Vergeben eigener Spitznamen für bekannte/aktive Geräte."""
    known = load_devices()
    all_macs = sorted(set(known.keys()) | set(current_devices.keys()))
    if not all_macs:
        print(style(tr("\n  Keine Geräte zum Benennen vorhanden.", "\n  No devices available to name."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
        return

    clear_screen()
    draw_nav_bar("network")
    draw_header(tr("GERÄTENAMEN VERGEBEN", "ASSIGN DEVICE ALIAS"), tr("Eigener Spitzname für MAC-Adressen", "Custom nickname for MAC addresses"))
    for idx, mac in enumerate(all_macs, start=1):
        known_info = known.get(mac, {}) if isinstance(known.get(mac), dict) else {}
        cur_info = current_devices.get(mac, {})
        ip = cur_info.get("ip") or known_info.get("ip") or "?"
        name = format_device_name(cur_info, known_info)
        tag = "" if mac in known else style(tr(" [NEU!]", " [NEW!]"), RED)
        print(f"  {style(f'[{idx}]', CYAN)} {ip:<15} MAC {mac}{name}{tag}")
    print()
    try:
        raw_idx = input(style(tr("  ╰─▸ Nummer wählen (leer = abbrechen): ", "  ╰─▸ Choose number (blank = cancel): "), CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return
    if not raw_idx:
        return
    try:
        selected_idx = int(raw_idx) - 1
    except ValueError:
        print(style(tr("  Bitte eine gültige Nummer eingeben.", "  Please enter a valid number."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
        return
    if not (0 <= selected_idx < len(all_macs)):
        print(style(tr("  Nummer außerhalb der Liste.", "  Number out of range."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
        return

    mac = all_macs[selected_idx]
    existing = known.get(mac, {}) if isinstance(known.get(mac), dict) else {}
    cur_info = current_devices.get(mac, {})
    old_alias = (existing.get("alias") or "").strip()
    hint = tr(f" (aktuell: {old_alias})", f" (current: {old_alias})") if old_alias else ""
    try:
        new_alias = input(style(tr(f"  ╰─▸ Spitzname für {mac}{hint} (leer = entfernen): ", f"  ╰─▸ Alias for {mac}{hint} (blank = remove): "), CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return

    upsert_device(
        mac,
        cur_info.get("ip") or existing.get("ip") or "",
        cur_info.get("hostname") or existing.get("hostname") or "",
        new_alias,
    )
    if new_alias:
        record_event("network", "info", tr(f"Gerät benannt: {mac} → {new_alias}", f"Device named: {mac} → {new_alias}"))
    else:
        record_event("network", "info", tr(f"Gerätename entfernt: {mac}", f"Device alias removed: {mac}"))
    clear_event_keys(f"net:new:{mac}")


def main_menu_screen(state: dict) -> str:
    """Interaktives Hauptmenü mit direktem Einstieg in jede Seite."""
    while True:
        clear_screen()
        draw_nav_bar("menu")
        ping_status = tr("Ping EIN", "Ping ON") if state["ping_subnet"] else tr("nur ARP", "ARP only")
        draw_header(
            tr("HAUPTMENÜ", "MAIN MENU"),
            f"{format_watch_dirs_summary(state['watch_dirs'])} · {ping_status} · "
            f"{tr('Netz', 'Network')}: {state['interval']}s · {tr('Dateien', 'Files')}: {LIVE_FILE_CHECK_INTERVAL}s",
        )
        print(f"  {style('[1]', CYAN)} {tr('Heimnetz-Check         ', 'Network Check          ')}{style(tr('→ Geräte, Spitznamen & neue IPs', '→ Devices, aliases & new IPs'), DIM)}")
        print(f"  {style('[2]', CYAN)} {tr('Datei-Tracker          ', 'File Tracker           ')}{style(tr('→ Geänderte/neue/gelöschte Dateien', '→ Modified/new/deleted files'), DIM)}")
        print(f"  {style('[3]', CYAN)} {tr('Komplett-Check         ', 'Full Check             ')}{style(tr('→ Beide Checks zusammen', '→ Both checks together'), DIM)}")
        print(f"  {style('[4]', GREEN)} {tr('Live-Überwachung       ', 'Live Watch             ')}{style(tr('→ Dauerüberwachung mit direktem Tab-Wechsel', '→ Continuous monitoring with tab switching'), DIM)}")
        print(f"  {style('[5]', GOLD)} {tr('Einstellungen          ', 'Settings               ')}{style(tr('→ Ordner, Ping, Muster, Sprache, Reset', '→ Folders, ping, patterns, language, reset'), DIM)}")
        print(f"  {style('[6]', CYAN)} {tr('Verlauf                ', 'History                ')}{style(tr('→ Ereignis-Protokoll, Filter & Export', '→ Event log, filters & export'), DIM)}")
        print(f"  {style('[B]', ORANGE)} {tr('Neu starten            ', 'Restart Watchman       ')}{style(tr('→ Watchman neu starten', '→ Restart Watchman'), DIM)}")
        print(f"  {style('[0]', DIM)} {tr('Beenden', 'Exit')}")
        print()
        print(style(tr("  Tipp: Tasten 1–6 oder ←/→ wechseln direkt ohne Enter.", "  Tip: Keys 1–6 or ←/→ switch directly without Enter."), DIM))

        key = read_key()
        if key == "ctrl_c":
            return "quit"
        if key == "b":
            return "restart"
        target = resolve_nav_key(key, "menu")
        if target and target != "menu":
            return target


def network_screen(state: dict) -> str:
    """Eigene interaktive Seite für den Heimnetz-Check."""
    reset_next = False
    while True:
        clear_screen()
        draw_nav_bar("network")
        ping_status = tr("Ping EIN", "Ping ON") if state["ping_subnet"] else tr("nur ARP", "ARP only")
        draw_header(tr("HEIMNETZ-CHECK", "NETWORK CHECK"), f"{tr('Modus', 'Mode')}: {ping_status}")
        run_network_check(
            ping_subnet=state["ping_subnet"],
            reset=reset_next,
            network_target_mode=state["network_target_mode"],
            network_target_value=state["network_target_value"],
        )
        reset_next = False

        ping_val = tr("EIN", "ON") if state["ping_subnet"] else tr("AUS", "OFF")
        ping_btn = style("[P]", CYAN) + f" Ping: {ping_val}"
        print_page_footer(
            f"{style('[R]', GREEN)} {tr('Neu', 'Scan')}   {ping_btn}   {style('[N]', CYAN)} {tr('Gerät benennen', 'Name device')}   {style('[X]', GOLD)} {tr('Basis neu', 'Reset base')}"
        )
        while True:
            key = read_key()
            if key == "ctrl_c":
                return "menu"
            if key == "r" or key == "enter":
                break
            if key == "p":
                state["ping_subnet"] = not state["ping_subnet"]
                break
            if key == "n":
                prompt_device_alias(read_arp_table())
                break
            if key == "x":
                preview = preview_baseline_reset(state["watch_dirs"], include_files=False)
                reset_next = confirm_baseline_reset(preview)
                break
            target = resolve_nav_key(key, "network")
            if target and target != "network":
                return target


def files_screen(state: dict) -> str:
    """Eigene interaktive Seite für den Datei-Tracker."""
    state.setdefault("text_diffs", False)
    reset_next = False
    while True:
        clear_screen()
        draw_nav_bar("files")
        draw_header(tr("DATEI-TRACKER", "FILE TRACKER"), f"{tr('Überwacht', 'Watching')}: {format_watch_dirs_summary(state['watch_dirs'])}")
        run_file_checks(
            state["watch_dirs"],
            reset=reset_next,
            max_files=state["max_files"],
            ignore_patterns=state["ignore_patterns"],
            skip_large_file_list=prompt_skip_file_list,
            scan_progress=make_file_scan_progress(),
            show_text_diffs=state["text_diffs"],
        )
        reset_next = False

        print_page_footer(
            f"{style('[R]', GREEN)} {tr('Neu', 'Scan')}   {style('[O]', CYAN)} {tr('Ordner', 'Folders')} ({len(state['watch_dirs'])})   {style('[G]', CYAN)} {tr('Ignorier-Muster', 'Ignore')}   {style('[X]', GOLD)} {tr('Basis neu', 'Reset base')}"
        )
        while True:
            key = read_key()
            if key == "ctrl_c":
                return "menu"
            if key == "r" or key == "enter":
                break
            if key == "o":
                prompt_watch_dirs(state)
                save_settings(state)
                break
            if key == "g":
                prompt_ignore_patterns(state)
                save_settings(state)
                break
            if key == "x":
                preview = preview_baseline_reset(state["watch_dirs"], include_network=False)
                reset_next = confirm_baseline_reset(preview)
                break
            target = resolve_nav_key(key, "files")
            if target and target != "files":
                return target


def full_check_screen(state: dict) -> str:
    """Eigene interaktive Seite für den Komplett-Check."""
    state.setdefault("text_diffs", False)
    while True:
        clear_screen()
        draw_nav_bar("full")
        ping_status = tr("Ping EIN", "Ping ON") if state["ping_subnet"] else tr("nur ARP", "ARP only")
        date_fmt = "%d.%m.%Y %H:%M:%S" if _LANG == "de" else "%Y-%m-%d %H:%M:%S"
        draw_header(tr("KOMPLETT-CHECK", "FULL CHECK"), f"{datetime.now().strftime(date_fmt)} · {ping_status}")
        run_network_check(
            ping_subnet=state["ping_subnet"],
            network_target_mode=state["network_target_mode"],
            network_target_value=state["network_target_value"],
        )
        run_file_checks(
            state["watch_dirs"],
            max_files=state["max_files"],
            ignore_patterns=state["ignore_patterns"],
            skip_large_file_list=prompt_skip_file_list,
            scan_progress=make_file_scan_progress(),
            show_text_diffs=state["text_diffs"],
        )

        ping_val = tr("EIN", "ON") if state["ping_subnet"] else tr("AUS", "OFF")
        ping_btn = style("[P]", CYAN) + f" Ping: {ping_val}"
        print_page_footer(
            f"{style('[R]', GREEN)} {tr('Neu scannen', 'Scan again')}   {ping_btn}   {style('[O]', CYAN)} {tr('Ordner', 'Folders')} ({len(state['watch_dirs'])})"
        )
        while True:
            key = read_key()
            if key == "ctrl_c":
                return "menu"
            if key == "r" or key == "enter":
                break
            if key == "p":
                state["ping_subnet"] = not state["ping_subnet"]
                save_settings(state)
                break
            if key == "o":
                prompt_watch_dirs(state)
                save_settings(state)
                break
            target = resolve_nav_key(key, "full")
            if target and target != "full":
                return target


def run_live_watch(state: dict, interactive: bool = False) -> str:
    """Dauerüberwachung auf eigenem Bildschirm – mit direktem Seitenwechsel."""
    state.setdefault("text_diffs", False)
    round_num = 0
    next_network_check = 0.0
    next_file_check = 0.0
    file_changed = threading.Event()
    observer = None
    event_watch = bool(state.get("event_watch", False))
    try:
        if event_watch and Observer is None:
            print(
                style(
                    tr(
                        "  Optionale Ereignisüberwachung fehlt; installiere watchdog oder nutze den normalen Polling-Modus.",
                        "  Optional event monitoring is unavailable; install watchdog or use normal polling.",
                    ),
                    GOLD,
                )
            )
            event_watch = False
        if event_watch:
            try:
                observer = start_file_observer(state["watch_dirs"], file_changed)
            except (OSError, RuntimeError) as error:
                print(
                    style(
                        tr(
                            f"  Ereignisüberwachung konnte nicht starten ({error}); normaler Polling-Modus bleibt aktiv.",
                            f"  Event monitoring could not start ({error}); normal polling remains active.",
                        ),
                        GOLD,
                    )
                )
            event_watch = observer is not None
        if event_watch and interactive:
            print(
                style(
                    tr(
                        f"  Ereignisüberwachung aktiv; vollständiger Fallback-Scan alle {EVENT_WATCH_FALLBACK_INTERVAL}s.",
                        f"  Event monitoring active; full fallback scan every {EVENT_WATCH_FALLBACK_INTERVAL}s.",
                    ),
                    DIM,
                )
            )
        while True:
            interval = max(1, int(state["interval"]))
            if interactive:
                clear_screen()
                draw_nav_bar("live")
            now = time.monotonic()
            if interactive:
                clock = datetime.now().strftime("%H:%M:%S")
                display_round = round_num + int(now >= next_network_check)
                draw_header(
                    tr("LIVE-ÜBERWACHUNG", "LIVE WATCH"),
                    f"{tr('Netzwerk-Runde', 'Network round')} {display_round} · {clock} · "
                    f"{tr('Dateien', 'Files')} "
                    f"{tr('ereignisbasiert', 'event-based') if event_watch else f'{LIVE_FILE_CHECK_INTERVAL}s'}",
                )
            if now >= next_network_check:
                round_num += 1
                run_network_check(
                    ping_subnet=state["ping_subnet"],
                    network_target_mode=state["network_target_mode"],
                    network_target_value=state["network_target_value"],
                )
                next_network_check = time.monotonic() + interval
            if now >= next_file_check or (event_watch and file_changed.is_set()):
                file_changed.clear()
                run_file_checks(
                    state["watch_dirs"],
                    max_files=state["max_files"],
                    ignore_patterns=state["ignore_patterns"],
                    quiet=True,
                    scan_progress=make_file_scan_progress() if interactive else None,
                    show_text_diffs=state["text_diffs"],
                )
                file_interval = EVENT_WATCH_FALLBACK_INTERVAL if event_watch else LIVE_FILE_CHECK_INTERVAL
                next_file_check = time.monotonic() + file_interval

            if not interactive:
                print(
                    style(
                        tr(
                            f"  Dateiänderungen {'ereignisbasiert' if event_watch else f'alle {LIVE_FILE_CHECK_INTERVAL}s'}; Netzwerk alle {interval}s. (Strg+C zum Beenden)",
                            f"  File changes {'event-based' if event_watch else f'every {LIVE_FILE_CHECK_INTERVAL}s'}; network every {interval}s. (Ctrl+C to stop)",
                        ),
                        DIM,
                    )
                )
                delay = min(next_file_check, next_network_check) - time.monotonic()
                if event_watch:
                    file_changed.wait(timeout=max(0.05, delay))
                else:
                    time.sleep(max(0.05, delay))
                continue

            ping_val = tr("EIN", "ON") if state["ping_subnet"] else tr("AUS", "OFF")
            ping_btn = style("[P]", CYAN) + f" Ping: {ping_val}"
            print_page_footer(
                f"{style('[R]', GREEN)} {tr('Sofort scannen', 'Scan now')}   {ping_btn}   "
                f"{style('[I]', CYAN)} {tr('Netzwerkintervall', 'Network interval')} ({interval}s)   "
                f"{tr('Dateien', 'Files')} "
                f"({tr('ereignisbasiert', 'event-based') if event_watch else f'{LIVE_FILE_CHECK_INTERVAL}s'})"
            )
            deadline = min(next_file_check, next_network_check)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                key = read_key(timeout=min(0.25, remaining))
                if key is None:
                    continue
                if key == "ctrl_c":
                    return "menu"
                if key == "r":
                    next_file_check = 0.0
                    next_network_check = 0.0
                    break
                if key == "p":
                    state["ping_subnet"] = not state["ping_subnet"]
                    next_network_check = 0.0
                    break
                if key == "i":
                    prompt_interval(state)
                    next_network_check = 0.0
                    break
                target = resolve_nav_key(key, "live")
                if target and target != "live":
                    return target
    except KeyboardInterrupt:
        print()
        return "menu"
    finally:
        if observer is not None:
            observer.stop()
            observer.join(timeout=5)


def settings_screen(state: dict) -> str:
    """Eigene interaktive Seite für Einstellungen (dauerhaft in SQLite gespeichert)."""
    state.setdefault("protected_dirs", [])
    state.setdefault("text_diffs", False)
    while True:
        clear_screen()
        draw_nav_bar("settings")
        draw_header(tr("EINSTELLUNGEN", "SETTINGS"), tr("Werden dauerhaft in watchman.db gespeichert", "Saved persistently in watchman.db"))
        ping_label = style(tr("EIN", "ON"), GREEN) if state["ping_subnet"] else style(tr("AUS", "OFF"), DIM)
        notify_label = style(tr("EIN", "ON"), GREEN) if state["notifications"] else style(tr("AUS", "OFF"), DIM)
        ignore_label = ", ".join(state["ignore_patterns"]) if state["ignore_patterns"] else tr("keine", "none")
        lang_label = "Deutsch" if _LANG == "de" else "English"
        print(f"  {style('[O]', CYAN)} {tr('Überwachte Ordner', 'Watched folders')} ({len(state['watch_dirs'])})      {style(format_watch_dirs_summary(state['watch_dirs']), BOLD)}")
        print(f"  {style('[C]', CYAN)} {tr('Geschützte Ordner', 'Protected folders')} ({len(state['protected_dirs'])})")
        print(f"  {style('[P]', CYAN)} {tr('Ping-Sweep umschalten       ', 'Toggle ping sweep           ')}{ping_label}")
        print(f"  {style('[N]', CYAN)} {tr('Netzwerkziel ändern         ', 'Change network target       ')}{style(format_network_target(state), BOLD)}")
        print(f"  {style('[I]', CYAN)} {tr('Netzwerkintervall ändern    ', 'Change network interval     ')}{style(str(state['interval']) + tr(' Sek.', ' sec'), BOLD)}")
        print(f"  {style('[G]', CYAN)} {tr('Ignorier-Muster ändern      ', 'Change ignore patterns      ')}{style(ignore_label, BOLD)}")
        print(f"  {style('[L]', CYAN)} {tr('Datei-Limit ändern          ', 'Change file limit           ')}{style(str(state['max_files']) + tr(' Dateien', ' files'), BOLD)}")
        text_diff_label = style(tr("EIN", "ON"), GREEN) if state["text_diffs"] else style(tr("AUS", "OFF"), DIM)
        print(f"  {style('[D]', CYAN)} {tr('Begrenzte Text-Diffs         ', 'Bounded text diffs          ')}{text_diff_label}")
        event_watch_label = (
            style(tr("EIN", "ON"), GREEN)
            if state.get("event_watch", False)
            else style(tr("AUS", "OFF"), DIM)
        )
        print(f"  {style('[W]', CYAN)} {tr('Ereignisbasierte Datei-Scans ', 'Event-based file scans      ')}{event_watch_label}")
        if state.get("event_watch", False) and Observer is None:
            print(style(f"      {tr('Optional: pip install watchdog', 'Optional: pip install watchdog')}", GOLD))
        integrity_label = style(tr("Warnung", "Warning"), GOLD) if _BASELINE_INTEGRITY_COMPROMISED else style(tr("OK", "OK"), GREEN)
        print(f"  {style('[J]', CYAN)} {tr('Integritätssiegel            ', 'Integrity seal              ')}{integrity_label}")
        if _BASELINE_INTEGRITY_COMPROMISED:
            print(f"      {style(_BASELINE_INTEGRITY_WARNING, GOLD)}")
        print(f"  {style('[A]', CYAN)} {tr('Live-Benachrichtigungen     ', 'Live notifications          ')}{notify_label}")
        print(f"  {style('[T]', CYAN)} {tr('Sprache wechseln            ', 'Switch language             ')}{style(lang_label, BOLD)}")
        print(f"  {style('[X]', GOLD)} {tr('Vergleichsstände neu setzen ', 'Reset baselines             ')}{style(tr('(Geräte & Dateien)', '(Devices & files)'), DIM)}")
        print(f"  {style('[B]', ORANGE)} {tr('Feuer-Banner abspielen      ', 'Replay fire banner          ')}{style(tr('(Start-Animation)', '(Startup animation)'), DIM)}")
        print()
        print_page_footer(
            f"{style('[O]', CYAN)} {tr('Ordner', 'Dir')} {style('[C]', CYAN)} {tr('Schutz', 'Protect')} {style('[P]', CYAN)} Ping {style('[N]', CYAN)} {tr('Ziel', 'Target')} {style('[I]', CYAN)} {tr('Int.', 'Int.')} {style('[G]', CYAN)} {tr('Must.', 'Ign.')} {style('[L]', CYAN)} Lim {style('[D]', CYAN)} Diff {style('[W]', CYAN)} Watch {style('[J]', CYAN)} Seal {style('[A]', CYAN)} Alert {style('[T]', CYAN)} DE/EN {style('[X]', GOLD)} Rst {style('[B]', ORANGE)} Fire"
        )

        key = read_key()
        if key == "ctrl_c":
            return "menu"
        if key == "o":
            prompt_watch_dirs(state)
            save_settings(state)
        elif key == "c":
            prompt_protected_dirs(state)
            save_settings(state)
        elif key == "p":
            state["ping_subnet"] = not state["ping_subnet"]
            save_settings(state)
        elif key == "n":
            prompt_network_target(state)
            save_settings(state)
        elif key == "i":
            prompt_interval(state)
            save_settings(state)
        elif key == "g":
            prompt_ignore_patterns(state)
            save_settings(state)
        elif key == "l":
            prompt_max_files(state)
            save_settings(state)
        elif key == "d":
            state["text_diffs"] = not state["text_diffs"]
            save_settings(state)
        elif key == "w":
            state["event_watch"] = not state.get("event_watch", False)
            save_settings(state)
        elif key == "j":
            prompt_accept_current_integrity()
        elif key == "a":
            state["notifications"] = not state["notifications"]
            set_notifications_enabled(state["notifications"])
            save_settings(state)
        elif key == "t":
            set_language("en" if _LANG == "de" else "de")
            save_settings(state)
        elif key == "x":
            clear_screen()
            draw_nav_bar("settings")
            draw_header(tr("VERGLEICHSSTAND NEU SETZEN", "RESET BASELINES"), tr("Aktueller Zustand wird als 'normal' gespeichert", "Current state will be saved as 'normal'"))
            preview = preview_baseline_reset(state["watch_dirs"])
            if confirm_baseline_reset(preview):
                run_network_check(
                    ping_subnet=state["ping_subnet"],
                    reset=True,
                    network_target_mode=state["network_target_mode"],
                    network_target_value=state["network_target_value"],
                )
                run_file_checks(
                    state["watch_dirs"],
                    reset=True,
                    max_files=state["max_files"],
                    ignore_patterns=state["ignore_patterns"],
                    scan_progress=make_file_scan_progress(),
                    show_text_diffs=state["text_diffs"],
                )
                wait_for_enter(tr("Enter für zurück zu den Einstellungen...", "Press Enter to return to settings..."))
        elif key == "b":
            play_animated_banner()
        else:
            target = resolve_nav_key(key, "settings")
            if target and target != "settings":
                return target


def prompt_export_events(events: list[dict[str, str]]) -> None:
    """Exportiert die aktuell angezeigten Ereignisse in MD, JSON oder CSV."""
    if not events:
        print(style(tr("\n  Keine Einträge zum Exportieren vorhanden.", "\n  No entries available to export."), GOLD))
        wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))
        return
    print(style(tr("\n  Export-Format: [1] Markdown (.md)   [2] JSON (.json)   [3] CSV (.csv)", "\n  Export format: [1] Markdown (.md)   [2] JSON (.json)   [3] CSV (.csv)"), CYAN))
    try:
        choice = input(style(tr("  ╰─▸ Format (1-3, leer = abbrechen): ", "  ╰─▸ Format (1-3, blank = cancel): "), CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return
    fmt_map = {"1": "md", "2": "json", "3": "csv"}
    fmt = fmt_map.get(choice)
    if not fmt:
        return
    try:
        raw_out = input(style(tr("  ╰─▸ Zieldatei (leer = Standard im Projektordner): ", "  ╰─▸ Target file (blank = default in project folder): "), CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return
    out_path = Path(raw_out) if raw_out else None
    try:
        redact_answer = input(
            style(
                tr("  ╰─▸ Nachrichten-Details schwärzen? [j/N]: ", "  ╰─▸ Redact message details? [y/N]: "),
                CYAN,
            )
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    redact = redact_answer in ("j", "y")
    try:
        saved = export_events(events, fmt, out_path, redact=redact)
        redacted_note = tr(" (Nachrichten geschwärzt)", " (messages redacted)") if redact else ""
        print(style(tr(f"  ✓ {len(events)} Eintrag/Einträge{redacted_note} exportiert nach: {saved}", f"  ✓ Exported {len(events)} entry/entries{redacted_note} to: {saved}"), GREEN))
    except OSError as error:
        print(style(tr(f"  Fehler beim Export: {error}", f"  Export failed: {error}"), RED))
    wait_for_enter(tr("Enter für Weiter...", "Press Enter to continue..."))


def history_screen(state: dict) -> str:
    """Eigene interaktive Seite für das Ereignis-Protokoll."""
    filters = ("alle", "alarme", "network", "files", "security", "auth", "dependencies", "threat_intel", "permissions", "triage")
    filter_idx = 0
    search_query = ""
    selected_index = 0
    while True:
        mode = filters[filter_idx]
        filter_labels = {
            "alle": tr("Alle", "All"),
            "alarme": tr("Nur Alarme", "Alerts only"),
            "network": tr("Heimnetz", "Network"),
            "files": tr("Dateien", "Files"),
            "security": tr("Sicherheit", "Security"),
            "auth": tr("Auth / Anomalien", "Auth / Anomalies"),
            "dependencies": tr("Abhängigkeiten", "Dependencies"),
            "threat_intel": tr("Threat Intel", "Threat Intel"),
            "permissions": tr("Rechte / Audit", "Permissions"),
            "triage": tr("Triage", "Triage"),
        }
        clear_screen()
        draw_nav_bar("history")
        total_events = count_history_entries()
        if mode == "alarme":
            shown = load_history_events(alerts_only=True, search=search_query, include_status=True)
        elif mode in ("network", "files", "security", "auth", "dependencies", "threat_intel", "permissions", "triage"):
            shown = load_history_events(kind=mode, search=search_query, include_status=True)
        else:
            shown = load_history_events(search=search_query, include_status=True)

        visible = list(reversed(shown[-18:]))
        if visible:
            selected_index = min(selected_index, len(visible) - 1)
        else:
            selected_index = 0
        search_info = f" · «{search_query}»" if search_query else ""
        draw_header(
            tr("VERLAUF & EREIGNIS-LOG", "HISTORY & EVENT LOG"),
            tr(
                f"{filter_labels[mode]}{search_info} · {len(shown)} von {total_events}",
                f"{filter_labels[mode]}{search_info} · {len(shown)} of {total_events}",
            ),
        )
        if not shown:
            print(f"  {style('•', DIM)} {tr('Keine passenden Einträge vorhanden.', 'No matching entries found.')}\n")
        else:
            for index, item in enumerate(visible):
                ts = item.get("timestamp", "")
                level = item.get("level", "info")
                msg = item.get("message", "")
                marker = "›" if index == selected_index else " "
                if level == "alert":
                    badge = style(tr("[ALARM]", "[ALERT]"), RED)
                elif level == "warn":
                    badge = style(tr("[HINW.]", "[WARN] "), GOLD)
                else:
                    badge = style("[INFO] ", GREEN)
                status = ""
                if item.get("event_key") is not None and level in ("alert", "warn"):
                    if item.get("acknowledged_at"):
                        status = style(tr(" [QUITTIERT]", " [ACKNOWLEDGED]"), DIM)
                    elif not item.get("active"):
                        status = style(tr(" [BEHOBEN]", " [RESOLVED]"), DIM)
                print(f" {style(marker, CYAN)} {style(ts, DIM)}  {badge} {msg}{status}")
            if len(shown) > 18:
                print(style(tr(f"\n  … {len(shown) - 18} ältere Einträge in {DB_FILE.name}.", f"\n  … {len(shown) - 18} older entries in {DB_FILE.name}."), DIM))
            print()

        print_page_footer(
            f"{style('[↑/↓]', CYAN)} {tr('Auswählen', 'Select')}   {style('[A]', GOLD)} {tr('Alarm quittieren', 'Acknowledge alert')}   {style('[F]', CYAN)} {filter_labels[mode]}   {style('[S]', CYAN)} {tr('Suche', 'Search')}   {style('[E]', GREEN)} Export   {style('[R]', GREEN)} {tr('Neu', 'Refresh')}   {style('[C]', GOLD)} {tr('Leeren', 'Clear')}"
        )
        while True:
            key = read_key()
            if key == "ctrl_c":
                return "menu"
            if key == "up":
                selected_index = max(0, selected_index - 1)
                break
            if key == "down":
                selected_index = min(max(0, len(visible) - 1), selected_index + 1)
                break
            if key == "f":
                filter_idx = (filter_idx + 1) % len(filters)
                selected_index = 0
                break
            if key == "s":
                try:
                    raw_q = input(style(tr("\n  ╰─▸ Suchtext (leer = Suche löschen): ", "\n  ╰─▸ Search text (blank = clear search): "), CYAN)).strip()
                except (EOFError, KeyboardInterrupt):
                    raw_q = search_query
                search_query = raw_q
                break
            if key == "e":
                prompt_export_events(
                    [
                        {name: item[name] for name in ("timestamp", "kind", "level", "message")}
                        for item in shown
                    ]
                )
                break
            if key == "r" or key == "enter":
                break
            if key == "a":
                if visible:
                    selected = visible[selected_index]
                    event_id = selected.get("id")
                    if (
                        isinstance(event_id, int)
                        and selected.get("active")
                        and selected.get("event_key") is not None
                        and selected.get("level") in ("alert", "warn")
                        and not selected.get("acknowledged_at")
                    ):
                        acknowledge_event(event_id)
                break
            if key == "c":
                try:
                    confirm = input(style(tr("\n  ╰─▸ Verlauf wirklich komplett leeren? (j/N): ", "\n  ╰─▸ Clear the entire event log? (y/N): "), GOLD)).strip().lower()
                except (EOFError, KeyboardInterrupt):
                    confirm = ""
                if confirm in ("j", "y"):
                    clear_events_file()
                break
            target = resolve_nav_key(key, "history")
            if target and target != "history":
                return target


def interactive_menu(state: dict, choose_language: bool = True) -> int:
    """Seiten-Router im eigenen Vollbild-Terminal."""
    routes = {
        "menu": main_menu_screen,
        "network": network_screen,
        "files": files_screen,
        "full": full_check_screen,
        "live": lambda s: run_live_watch(s, interactive=True),
        "settings": settings_screen,
        "history": history_screen,
    }
    restart_requested = False
    enter_alt_screen()
    try:
        if choose_language:
            picked = language_select_screen()
            if picked is None:
                return 0
            set_language(picked)
            save_settings(state)
        play_animated_banner()
        current = "menu"
        while current != "quit":
            handler = routes.get(current, main_menu_screen)
            current = handler(state)
            if current == "restart":
                restart_requested = True
                break
    finally:
        exit_alt_screen()
    if restart_requested:
        try:
            os.execv(sys.executable, [sys.executable, *sys.argv])
        except OSError as error:
            print(
                style(
                    tr(f"Neustart fehlgeschlagen: {error}", f"Restart failed: {error}"),
                    RED,
                ),
                file=sys.stderr,
            )
            return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Watchman: Home Network & File Integrity Watcher (DE/EN).")
    parser.add_argument("--lang", choices=("de", "en"), default=None, help="Sprache / Language (de or en).")
    parser.add_argument("--network", action="store_true", help="Direkt nur den Heimnetz-Check ausführen / Run network check only.")
    parser.add_argument("--files", action="store_true", help="Direkt nur den Datei-Tracker ausführen / Run file tracker only.")
    parser.add_argument("--once", action="store_true", help="Einmal ohne Menü durchlaufen / Run once without menu.")
    parser.add_argument("--security-audit", action="store_true", help="Nur lesende Sicherheitsprüfung des eigenen macOS-Geräts / Run a read-only security audit of this macOS device.")
    parser.add_argument("--protect-dir", action="append", default=None, metavar="PATH", help="Ordnerberechtigungen im Sicherheitsbericht prüfen (mehrfach nutzbar) / Include folder permissions in the security report (repeatable).")
    parser.add_argument("--startup-audit", action="store_true", help="Optional Anmeldeobjekte und LaunchAgents prüfen / Optionally audit login items and LaunchAgents.")
    parser.add_argument("--reset-startup-baseline", action="store_true", help="Nach eigener Prüfung Startobjekt-Baseline neu speichern / Reset startup-item baseline after review.")
    parser.add_argument("--auth-audit", action="store_true", help="Nur lesende Auth-Log- & Brute-Force-Anomalieprüfung / Run read-only auth log & brute-force anomaly audit.")
    parser.add_argument("--auth-log", default=None, metavar="PATH", help="Eigene Auth-Log-Datei für --auth-audit lesen / Custom auth log file for --auth-audit.")
    parser.add_argument("--auth-window", type=int, default=anomaly_detector.DEFAULT_WINDOW_SECONDS, metavar="SEC", help=f"Zeitfenster für Brute-Force-Erkennung in Sekunden / Sliding window in seconds (default: {anomaly_detector.DEFAULT_WINDOW_SECONDS}).")
    parser.add_argument("--auth-threshold", type=int, default=anomaly_detector.DEFAULT_FAILED_THRESHOLD, metavar="N", help=f"Schwelle fehlgeschlagener Logins pro Fenster / Failed login threshold per window (default: {anomaly_detector.DEFAULT_FAILED_THRESHOLD}).")
    parser.add_argument("--auth-lookback", type=int, default=60, metavar="MIN", help="Rückblick-Zeitraum für System-Logs in Minuten / Lookback period for system logs in minutes (default: 60).")
    parser.add_argument("--dep-audit", action="store_true", help="Abhängigkeiten (requirements, pyproject, package-lock, Cargo.lock) über OSV.dev auf CVEs prüfen / Audit dependencies for known CVEs via OSV.dev.")
    parser.add_argument("--dep-offline", action="store_true", help="Nur Manifeste einlesen, ohne OSV.dev abzufragen / Parse manifests only without querying OSV.dev.")
    parser.add_argument("--threat-intel", action="store_true", help="Öffentliche IPs, Domains und optional Hashes gegen AbuseIPDB, VirusTotal oder lokale IOC-Listen prüfen / Enrich IOCs against AbuseIPDB, VirusTotal, or a local IOC file.")
    parser.add_argument("--ioc-file", default=None, metavar="PATH", help="Lokale Offline-IOC-Liste (Text oder JSON) für --threat-intel / Local offline IOC blocklist for --threat-intel.")
    parser.add_argument("--ti-ip", action="append", default=None, metavar="IP", help="IP-Adresse prüfen (mehrfach nutzbar) / IP indicator to check (repeatable).")
    parser.add_argument("--ti-domain", action="append", default=None, metavar="DOMAIN", help="Domain prüfen (mehrfach nutzbar) / Domain indicator to check (repeatable).")
    parser.add_argument("--ti-hash", action="append", default=None, metavar="SHA256", help="SHA-256-Hash prüfen (mehrfach nutzbar) / SHA-256 hash indicator to check (repeatable).")
    parser.add_argument("--ti-include-hashes", action="store_true", help="SHA-256-Hashes aus Watchman-Baselines einbeziehen / Include SHA-256 hashes from Watchman baselines.")
    parser.add_argument("--ti-no-cache", action="store_true", help="Lokalen Threat-Intel-Cache für diesen Lauf umgehen / Bypass local threat-intel cache.")
    parser.add_argument("--perm-audit", action="store_true", help="Nur lesendes Privilege- & Permission-Audit (SSH-Rechte, SUID/SGID, PATH, Cronjobs/Tasks) / Run read-only privilege & permission audit.")
    parser.add_argument("--triage", action="store_true", help="Forensischen Incident-Triage-Snapshot erstellen (Prozesse, Sockets, Logins, Watchman-Alarme) / Collect read-only incident triage snapshot.")
    parser.add_argument("--triage-format", choices=("json", "md"), default="json", help="Format für --triage (json oder md) / Output format for --triage (json or md).")
    parser.add_argument("--triage-out", default=None, metavar="PATH", help="Zielpfad für den Triage-Snapshot / Target path for the triage snapshot.")
    parser.add_argument("--watch", type=int, metavar="SEC", help="Dauerüberwachung starten / Start live watch.")
    parser.add_argument("--ping-subnet", action="store_true", help="ARP-Tabelle per Ping-Sweep auffrischen / Refresh ARP via ping sweep.")
    network_target = parser.add_mutually_exclusive_group()
    network_target.add_argument(
        "--interface",
        metavar="NAME",
        help="Schnittstelle für den Ping-Sweep (aktiviert ihn) / Interface for ping sweep (enables it).",
    )
    network_target.add_argument(
        "--subnet",
        metavar="CIDR",
        help="IPv4-Subnetz für den Ping-Sweep (aktiviert ihn) / IPv4 subnet for ping sweep (enables it).",
    )
    parser.add_argument("-d", "--dir", action="append", default=None, help="Ordner für den Datei-Tracker (mehrfach nutzbar) / Watched folder (repeatable).")
    parser.add_argument("--ignore", default="", help="Kommagetrennte Ignorier-Muster / Comma-separated ignore patterns.")
    parser.add_argument("--max-files", type=int, default=MAX_FILES, help=f"Maximale Dateianzahl / Max files (default: {MAX_FILES}).")
    parser.add_argument("--text-diffs", action="store_true", help="Begrenzte Text-Diffs für kleine UTF-8-Dateien aktivieren / Enable bounded text diffs for small UTF-8 files.")
    parser.add_argument("--accept-integrity", action="store_true", help="Aktuellen lokalen Baseline-Zustand als vertrauenswürdig versiegeln / Trust and seal the current local baseline state.")
    parser.add_argument("--export-logs", choices=("md", "json", "csv"), help="Ereignis-Log exportieren / Export event log.")
    parser.add_argument("--export-out", default=None, help="Zielpfad für --export-logs / Target path for --export-logs.")
    parser.add_argument("--redact", action="store_true", help="Nachrichten im Ereignis-Export schwärzen / Redact event export messages.")
    parser.add_argument("--notify", action="store_true", help="Native Benachrichtigungen aktivieren / Enable live notifications.")
    parser.add_argument("--json", action="store_true", help="Maschinenlesbare JSON-Ausgabe / Emit machine-readable JSON.")
    parser.add_argument("--preview-reset-baseline", action="store_true", help="Baseline-Reset ohne Änderungen vorschauen / Preview a baseline reset without changing data.")
    parser.add_argument("--reset-baseline", action="store_true", help="Vergleichsstand neu speichern / Reset baselines.")
    parser.add_argument("--confirm-reset-baseline", action="store_true", help="Vorschau des Baseline-Resets bestätigen / Confirm baseline reset after preview.")
    autostart = parser.add_mutually_exclusive_group()
    autostart.add_argument("--install-autostart", action="store_true", help="Autostart installieren / Install autostart.")
    autostart.add_argument("--remove-autostart", action="store_true", help="Autostart entfernen / Remove autostart.")
    autostart.add_argument("--autostart-status", action="store_true", help="Autostart-Status anzeigen / Show autostart status.")
    args = parser.parse_args()

    if args.reset_baseline and not args.confirm_reset_baseline:
        parser.error("--reset-baseline requires --confirm-reset-baseline.")
    if args.confirm_reset_baseline and not args.reset_baseline:
        parser.error("--confirm-reset-baseline requires --reset-baseline.")
    if args.reset_baseline and args.watch is not None:
        parser.error("--reset-baseline cannot be combined with --watch.")
    if args.preview_reset_baseline and (args.reset_baseline or args.confirm_reset_baseline or args.watch is not None):
        parser.error("--preview-reset-baseline cannot be combined with reset or watch options.")
    if args.reset_baseline and args.export_logs:
        parser.error("--reset-baseline cannot be combined with --export-logs.")
    if args.preview_reset_baseline and (args.once or args.export_logs or args.accept_integrity):
        parser.error("--preview-reset-baseline cannot be combined with scan, export, or integrity options.")

    if args.install_autostart or args.remove_autostart or args.autostart_status:
        if any((args.security_audit, args.auth_audit, args.dep_audit, args.threat_intel, args.perm_audit, args.triage, args.network, args.files, args.once, args.watch is not None, args.reset_baseline, args.preview_reset_baseline, args.export_logs, args.json)):
            parser.error("Autostart options cannot be combined with scan, audit, export, or reset options.")
        saved = load_settings()
        interval = saved.get("interval", 30)
        try:
            action = "install" if args.install_autostart else "remove" if args.remove_autostart else "status"
            print(manage_autostart(action, interval if isinstance(interval, int) else 30))
        except (OSError, RuntimeError) as error:
            print(style(tr(f"Autostart fehlgeschlagen: {error}", f"Autostart failed: {error}"), RED), file=sys.stderr)
            return 1
        return 0

    if args.security_audit:
        if (
            args.auth_audit
            or args.auth_log
            or args.dep_audit
            or args.dep_offline
            or args.threat_intel
            or args.ioc_file
            or args.perm_audit
            or args.triage
            or args.network
            or args.files
            or args.once
            or args.watch is not None
            or args.ping_subnet
            or args.interface is not None
            or args.subnet is not None
            or args.dir
            or args.ignore
            or args.export_logs
            or args.export_out
            or args.redact
            or args.reset_baseline
            or args.confirm_reset_baseline
            or args.preview_reset_baseline
            or args.text_diffs
            or args.accept_integrity
        ):
            parser.error("--security-audit cannot be combined with scan, export, or reset options.")
        if args.lang:
            set_language(args.lang)
        if args.reset_startup_baseline and not args.startup_audit:
            parser.error("--reset-startup-baseline requires --startup-audit.")
        if args.notify:
            set_notifications_enabled(True)
        else:
            notifications_enabled, notification_error = load_notifications_read_only()
            set_notifications_enabled(notifications_enabled)
            if notification_error:
                print(
                    style(
                        tr(
                            f"macOS-Mitteilungen deaktiviert: Einstellung nicht lesbar ({notification_error}).",
                            f"macOS notifications disabled: could not read setting ({notification_error}).",
                        ),
                        GOLD,
                    ),
                    file=sys.stderr,
                )
        saved_protected_dirs, profile_error = load_protected_directories_read_only()
        protected_dirs = list(dict.fromkeys([*saved_protected_dirs, *(args.protect_dir or [])]))
        report = run_security_posture_check(
            protected_dirs,
            include_startup_items=args.startup_audit,
            reset_startup_baseline=args.reset_startup_baseline,
        )
        if profile_error:
            report["checks"].append(profile_error)
            report["summary"]["unknown"] += 1
        record_security_audit(report)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print_security_posture_report(report)
        return security_posture_exit_code(report)

    if args.protect_dir:
        parser.error("--protect-dir requires --security-audit.")
    if args.startup_audit or args.reset_startup_baseline:
        parser.error("--startup-audit and --reset-startup-baseline require --security-audit.")

    if args.auth_audit:
        if (
            args.security_audit
            or args.dep_audit
            or args.dep_offline
            or args.threat_intel
            or args.ioc_file
            or args.perm_audit
            or args.triage
            or args.network
            or args.files
            or args.once
            or args.watch is not None
            or args.ping_subnet
            or args.interface is not None
            or args.subnet is not None
            or args.dir
            or args.ignore
            or args.export_logs
            or args.export_out
            or args.redact
            or args.reset_baseline
            or args.confirm_reset_baseline
            or args.preview_reset_baseline
            or args.text_diffs
            or args.accept_integrity
        ):
            parser.error("--auth-audit cannot be combined with scan, export, or reset options.")
        if args.lang:
            set_language(args.lang)
        if args.notify:
            set_notifications_enabled(True)
        else:
            notifications_enabled, notification_error = load_notifications_read_only()
            set_notifications_enabled(notifications_enabled)
            if notification_error:
                print(
                    style(
                        tr(
                            f"Benachrichtigungen deaktiviert: Einstellung nicht lesbar ({notification_error}).",
                            f"Notifications disabled: could not read setting ({notification_error}).",
                        ),
                        GOLD,
                    ),
                    file=sys.stderr,
                )
        recent_files = load_recent_file_change_events(
            within_seconds=max(3600, args.auth_lookback * 60 + anomaly_detector.DEFAULT_CORRELATION_WINDOW_SECONDS)
        )
        auth_report = anomaly_detector.run_auth_audit(
            log_path=Path(args.auth_log) if args.auth_log else None,
            window_seconds=args.auth_window,
            failed_threshold=args.auth_threshold,
            lookback_minutes=args.auth_lookback,
            recent_file_events=recent_files,
        )
        record_auth_audit(auth_report)
        if args.json:
            print(json.dumps(auth_report, indent=2, ensure_ascii=False))
        else:
            print_auth_audit_report(auth_report)
        return anomaly_detector.auth_audit_exit_code(auth_report)

    if args.auth_log:
        parser.error("--auth-log requires --auth-audit.")
    if args.auth_window != anomaly_detector.DEFAULT_WINDOW_SECONDS:
        parser.error("--auth-window requires --auth-audit.")
    if args.auth_threshold != anomaly_detector.DEFAULT_FAILED_THRESHOLD:
        parser.error("--auth-threshold requires --auth-audit.")
    if args.auth_lookback != 60:
        parser.error("--auth-lookback requires --auth-audit.")

    if args.dep_audit:
        if (
            args.security_audit
            or args.auth_audit
            or args.threat_intel
            or args.ioc_file
            or args.perm_audit
            or args.triage
            or args.network
            or args.files
            or args.once
            or args.watch is not None
            or args.ping_subnet
            or args.interface is not None
            or args.subnet is not None
            or args.ignore
            or args.export_logs
            or args.export_out
            or args.redact
            or args.reset_baseline
            or args.confirm_reset_baseline
            or args.preview_reset_baseline
            or args.text_diffs
            or args.accept_integrity
        ):
            parser.error("--dep-audit cannot be combined with scan, export, or reset options.")
        if args.lang:
            set_language(args.lang)
        if args.notify:
            set_notifications_enabled(True)
        else:
            notifications_enabled, notification_error = load_notifications_read_only()
            set_notifications_enabled(notifications_enabled)
            if notification_error:
                print(
                    style(
                        tr(
                            f"Benachrichtigungen deaktiviert: Einstellung nicht lesbar ({notification_error}).",
                            f"Notifications disabled: could not read setting ({notification_error}).",
                        ),
                        GOLD,
                    ),
                    file=sys.stderr,
                )
        if args.dir:
            dep_dirs = [Path(p).expanduser().resolve() for p in args.dir]
        else:
            saved_dep_dirs = load_settings().get("watch_dirs", [])
            dep_dirs = (
                [Path(str(p)).expanduser().resolve() for p in saved_dep_dirs]
                if isinstance(saved_dep_dirs, list) and saved_dep_dirs
                else [Path(".").resolve()]
            )
        dep_report = dependency_auditor.run_dependency_audit(dep_dirs, offline=args.dep_offline)
        record_dependency_audit(dep_report)
        if args.json:
            print(json.dumps(dep_report, indent=2, ensure_ascii=False))
        else:
            print_dependency_audit_report(dep_report)
        return dependency_auditor.dependency_audit_exit_code(dep_report)

    if args.dep_offline:
        parser.error("--dep-offline requires --dep-audit.")

    if args.threat_intel:
        if (
            args.security_audit
            or args.auth_audit
            or args.dep_audit
            or args.perm_audit
            or args.triage
            or args.network
            or args.files
            or args.once
            or args.watch is not None
            or args.ping_subnet
            or args.interface is not None
            or args.subnet is not None
            or args.dir
            or args.ignore
            or args.export_logs
            or args.export_out
            or args.redact
            or args.reset_baseline
            or args.confirm_reset_baseline
            or args.preview_reset_baseline
            or args.text_diffs
            or args.accept_integrity
        ):
            parser.error("--threat-intel cannot be combined with scan, export, or reset options.")
        if args.lang:
            set_language(args.lang)
        if args.notify:
            set_notifications_enabled(True)
        else:
            notifications_enabled, notification_error = load_notifications_read_only()
            set_notifications_enabled(notifications_enabled)
            if notification_error:
                print(
                    style(
                        tr(
                            f"Benachrichtigungen deaktiviert: Einstellung nicht lesbar ({notification_error}).",
                            f"Notifications disabled: could not read setting ({notification_error}).",
                        ),
                        GOLD,
                    ),
                    file=sys.stderr,
                )
        indicators: list[threat_intel.Indicator] = []
        for raw_ip in args.ti_ip or []:
            indicators.append(threat_intel.Indicator(kind="ip", value=raw_ip, origin="cli"))
        for raw_dom in args.ti_domain or []:
            indicators.append(threat_intel.Indicator(kind="domain", value=raw_dom, origin="cli"))
        for raw_hash in args.ti_hash or []:
            indicators.append(threat_intel.Indicator(kind="sha256", value=raw_hash, origin="cli"))
        if DB_FILE.exists():
            indicators.extend(threat_intel.extract_ips_from_events(load_events(limit=200)))
        if args.ti_include_hashes:
            indicators.extend(load_baseline_sha256_indicators(limit=20))
        ti_report = threat_intel.run_threat_intel_audit(
            indicators,
            ioc_file=Path(args.ioc_file) if args.ioc_file else None,
            cache_lookup=None if args.ti_no_cache else load_threat_intel_cache,
            cache_store=None if args.ti_no_cache else save_threat_intel_cache,
            use_cache=not args.ti_no_cache,
        )
        record_threat_intel_audit(ti_report)
        if args.json:
            print(json.dumps(ti_report, indent=2, ensure_ascii=False))
        else:
            print_threat_intel_report(ti_report)
        return threat_intel.threat_intel_exit_code(ti_report)

    if any((args.ioc_file, args.ti_ip, args.ti_domain, args.ti_hash, args.ti_include_hashes, args.ti_no_cache)):
        parser.error("Threat-intel options require --threat-intel.")

    if args.perm_audit:
        if (
            args.security_audit
            or args.auth_audit
            or args.dep_audit
            or args.threat_intel
            or args.triage
            or args.network
            or args.files
            or args.once
            or args.watch is not None
            or args.ping_subnet
            or args.interface is not None
            or args.subnet is not None
            or args.ignore
            or args.export_logs
            or args.export_out
            or args.redact
            or args.reset_baseline
            or args.confirm_reset_baseline
            or args.preview_reset_baseline
            or args.text_diffs
            or args.accept_integrity
        ):
            parser.error("--perm-audit cannot be combined with scan, export, or reset options.")
        if args.lang:
            set_language(args.lang)
        if args.notify:
            set_notifications_enabled(True)
        else:
            notifications_enabled, notification_error = load_notifications_read_only()
            set_notifications_enabled(notifications_enabled)
            if notification_error:
                print(
                    style(
                        tr(
                            f"Benachrichtigungen deaktiviert: Einstellung nicht lesbar ({notification_error}).",
                            f"Notifications disabled: could not read setting ({notification_error}).",
                        ),
                        GOLD,
                    ),
                    file=sys.stderr,
                )
        if args.dir:
            perm_dirs = [Path(p).expanduser().resolve() for p in args.dir]
        else:
            saved_perm_dirs = load_settings().get("watch_dirs", [])
            perm_dirs = (
                [Path(str(p)).expanduser().resolve() for p in saved_perm_dirs]
                if isinstance(saved_perm_dirs, list) and saved_perm_dirs
                else [Path(".").resolve()]
            )
        perm_report = permission_audit.run_permission_audit(perm_dirs)
        record_permission_audit(perm_report)
        if args.json:
            print(json.dumps(perm_report, indent=2, ensure_ascii=False))
        else:
            print_permission_audit_report(perm_report)
        return permission_audit.permission_audit_exit_code(perm_report)

    if args.triage:
        if (
            args.security_audit
            or args.auth_audit
            or args.dep_audit
            or args.threat_intel
            or args.perm_audit
            or args.network
            or args.files
            or args.once
            or args.watch is not None
            or args.ping_subnet
            or args.interface is not None
            or args.subnet is not None
            or args.dir
            or args.ignore
            or args.export_logs
            or args.export_out
            or args.reset_baseline
            or args.confirm_reset_baseline
            or args.preview_reset_baseline
            or args.text_diffs
            or args.accept_integrity
        ):
            parser.error("--triage cannot be combined with scan, export, or reset options.")
        if args.lang:
            set_language(args.lang)
        alerts = load_events(limit=50, alerts_only=True) if DB_FILE.exists() else []
        bundle = incident_triage.collect_triage_bundle(watchman_alerts=alerts, redact=args.redact)
        ts_slug = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_out = BASE_DIR / f"watchman_triage_{ts_slug}.{args.triage_format}"
        out_path = Path(args.triage_out) if args.triage_out else default_out
        saved_path, sha256_hex = incident_triage.write_triage_bundle(
            bundle, out_path, fmt=args.triage_format
        )
        record_event(
            "triage",
            "info",
            tr(
                f"Triage-Snapshot erstellt: {saved_path.name} (SHA-256: {sha256_hex[:12]}…)",
                f"Triage snapshot created: {saved_path.name} (SHA-256: {sha256_hex[:12]}…)",
            ),
            notify=False,
        )
        summary_payload = {
            "saved": str(saved_path),
            "format": args.triage_format,
            "sha256": sha256_hex,
            "redacted": args.redact,
            "processes": len(bundle["processes"]["entries"]),
            "network_connections": len(bundle["network_connections"]["entries"]),
            "recent_logins": len(bundle["recent_logins"]["entries"]),
            "watchman_alerts": len(bundle["watchman_alerts"]),
        }
        if args.json:
            print(json.dumps(summary_payload, indent=2, ensure_ascii=False))
        else:
            print(style(tr("INCIDENT-TRIAGE-SNAPSHOT ERSTELLT", "INCIDENT TRIAGE SNAPSHOT CREATED"), CYAN))
            print(f"  {tr('Datei', 'File')}: {saved_path}")
            print(f"  SHA-256: {sha256_hex}")
            print(
                f"  {tr('Prozesse', 'Processes')}: {summary_payload['processes']} · "
                f"{tr('Sockets', 'Sockets')}: {summary_payload['network_connections']} · "
                f"{tr('Logins', 'Logins')}: {summary_payload['recent_logins']} · "
                f"{tr('Alarme', 'Alerts')}: {summary_payload['watchman_alerts']}"
            )
        return 0

    if args.triage_out or args.triage_format != "json":
        parser.error("--triage-out and --triage-format require --triage.")

    if args.redact and not args.export_logs:
        parser.error("--redact requires --export-logs.")

    cli_network_interface = None
    cli_network_target = args.interface is not None or args.subnet is not None
    if args.subnet is not None:
        cli_network_interface = _parse_ipv4_interface(args.subnet)
        if cli_network_interface is None:
            parser.error("--subnet must be a valid, usable IPv4 CIDR.")
    elif args.interface is not None:
        cli_network_interface = detect_named_interface(args.interface)
        if cli_network_interface is None:
            parser.error(f"Could not find a usable IPv4 address for interface {args.interface!r}.")

    db_was_present = DB_FILE.exists()
    saved_settings = load_settings()
    if args.lang:
        set_language(args.lang)
    elif isinstance(saved_settings.get("lang"), str):
        set_language(str(saved_settings["lang"]))

    integrity_warnings = verify_baseline_integrity(db_was_present)
    for warning in integrity_warnings:
        record_event("integrity", "warn", warning, notify=False)
        if not args.json:
            print(style(tr(f"Integritätswarnung: {warning}", f"Integrity warning: {warning}"), GOLD), file=sys.stderr)
    if args.accept_integrity:
        update_baseline_integrity_seal(accept_current=True)
        record_event(
            "integrity",
            "info",
            tr("Lokales Integritätssiegel für den aktuellen Zustand neu gesetzt.", "Local integrity seal reset for the current state."),
            notify=False,
        )

    if args.export_logs:
        events = load_history_events()
        out_path = Path(args.export_out) if args.export_out else None
        saved = export_events(events, args.export_logs, out_path, redact=args.redact)
        if args.json:
            print(json.dumps({"exported": str(saved), "count": len(events), "redacted": args.redact}, ensure_ascii=False))
        else:
            redacted_note = tr(" (Nachrichten geschwärzt)", " (messages redacted)") if args.redact else ""
            print(tr(f"Exportiert ({len(events)} Einträge){redacted_note}: {saved}", f"Exported ({len(events)} entries){redacted_note}: {saved}"))
        return 0

    if args.dir:
        raw_dirs = args.dir
    elif isinstance(saved_settings.get("watch_dirs"), list) and saved_settings["watch_dirs"]:
        raw_dirs = [str(p) for p in saved_settings["watch_dirs"]]
    else:
        raw_dirs = ["."]

    watch_dirs: list[Path] = []
    for raw in raw_dirs:
        resolved = Path(raw).expanduser().resolve()
        if resolved not in watch_dirs:
            watch_dirs.append(resolved)

    raw_protected_dirs = saved_settings.get("protected_dirs", [])
    protected_dirs: list[Path] = []
    if isinstance(raw_protected_dirs, list):
        for raw in raw_protected_dirs:
            if isinstance(raw, str):
                resolved = Path(raw).expanduser().resolve()
                if resolved not in protected_dirs:
                    protected_dirs.append(resolved)

    default_ping = bool(saved_settings.get("ping_subnet", False))
    saved_target_mode = saved_settings.get("network_target_mode", "auto")
    saved_target_value = saved_settings.get("network_target_value", "")
    network_target_mode, network_target_value = normalize_network_target(saved_target_mode, saved_target_value)
    if not cli_network_target and saved_target_mode != network_target_mode and saved_target_mode != "auto":
        print(
            style(
                tr(
                    "Gespeichertes Netzwerkziel ist ungültig; automatische Erkennung wird verwendet.",
                    "Saved network target is invalid; automatic detection will be used.",
                ),
                GOLD,
            ),
            file=sys.stderr,
        )
    if args.subnet is not None:
        network_target_mode = "subnet"
        network_target_value = str(cli_network_interface)
    elif args.interface is not None:
        network_target_mode = "interface"
        network_target_value = args.interface

    default_interval = int(saved_settings.get("interval", 30)) if isinstance(saved_settings.get("interval"), int) else 30
    default_ignore = (
        [str(p) for p in saved_settings["ignore_patterns"]]
        if isinstance(saved_settings.get("ignore_patterns"), list)
        else []
    )
    default_max_files = int(saved_settings.get("max_files", MAX_FILES)) if isinstance(saved_settings.get("max_files"), int) else MAX_FILES
    default_text_diffs = bool(saved_settings.get("text_diffs", False))
    default_notify = bool(saved_settings.get("notifications", False))

    state = {
        "watch_dirs": watch_dirs,
        "protected_dirs": protected_dirs,
        "ping_subnet": bool(args.ping_subnet or cli_network_target) or default_ping,
        "network_target_mode": network_target_mode,
        "network_target_value": network_target_value,
        "interval": max(5, args.watch) if args.watch else max(5, default_interval),
        "ignore_patterns": parse_ignore_patterns(args.ignore) if args.ignore else default_ignore,
        "max_files": max(10, args.max_files) if args.max_files != MAX_FILES else max(10, default_max_files),
        "text_diffs": bool(args.text_diffs or default_text_diffs),
        "event_watch": bool(saved_settings.get("event_watch", False)),
        "notifications": bool(args.notify) or default_notify,
    }
    set_notifications_enabled(state["notifications"])

    direct_mode = (
        args.network
        or args.files
        or args.once
        or args.reset_baseline
        or args.preview_reset_baseline
        or args.watch is not None
        or args.json
        or cli_network_target
        or args.text_diffs
        or args.accept_integrity
    )
    if not direct_mode and sys.stdin.isatty() and sys.stdout.isatty():
        return interactive_menu(state, choose_language=(args.lang is None))

    if args.watch is not None:
        run_live_watch(state)
        return 0

    run_net = args.network or cli_network_target or not args.files
    run_fil = args.files or not args.network and not cli_network_target

    if args.preview_reset_baseline:
        with contextlib.redirect_stdout(sys.stderr if args.json else sys.stdout):
            preview = preview_baseline_reset(
                state["watch_dirs"], include_network=run_net, include_files=run_fil
            )
            if not args.json:
                print_baseline_reset_preview(preview)
        if args.json:
            print(json.dumps({"baseline_reset_preview": preview}, indent=2, ensure_ascii=False))
        return 0

    if args.reset_baseline and args.json:
        with contextlib.redirect_stdout(sys.stderr):
            reset_preview = preview_baseline_reset(
                state["watch_dirs"], include_network=run_net, include_files=run_fil
            )
    else:
        reset_preview = (
            preview_baseline_reset(state["watch_dirs"], include_network=run_net, include_files=run_fil)
            if args.reset_baseline
            else None
        )
    if reset_preview is not None:
        if args.json:
            with contextlib.redirect_stdout(sys.stderr):
                print_baseline_reset_preview(reset_preview)
        else:
            print_baseline_reset_preview(reset_preview)

    if args.json:
        buf = io.StringIO()
        net_result = None
        file_result = None
        with contextlib.redirect_stdout(buf):
            if run_net:
                active, new_cnt = run_network_check(
                    ping_subnet=state["ping_subnet"],
                    reset=args.reset_baseline,
                    network_target_mode=state["network_target_mode"],
                    network_target_value=state["network_target_value"],
                )
                net_result = {"active_devices": active, "new_devices": new_cnt}
            if run_fil:
                checked, changes, incomplete = run_file_checks(
                    state["watch_dirs"],
                    reset=args.reset_baseline,
                    max_files=state["max_files"],
                    ignore_patterns=state["ignore_patterns"],
                    show_text_diffs=state["text_diffs"],
                )
                file_result = {
                    "folders": [str(p) for p in state["watch_dirs"]],
                    "checked_files": checked,
                    "changes": changes,
                    "incomplete": incomplete,
                    "scan_status": [
                        {
                            "folder": str(folder),
                            **(load_file_scan_status(str(folder.resolve())) or {}),
                        }
                        for folder in state["watch_dirs"]
                    ],
                }
        result = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "language": _LANG,
            "network": net_result,
            "files": file_result,
        }
        if reset_preview is not None:
            result["baseline_reset_preview"] = reset_preview
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    print()
    draw_header("SCAN", datetime.now().strftime("%d.%m.%Y %H:%M:%S"))
    if run_net:
        run_network_check(
            ping_subnet=state["ping_subnet"],
            reset=args.reset_baseline,
            network_target_mode=state["network_target_mode"],
            network_target_value=state["network_target_value"],
        )
    if run_fil:
        run_file_checks(
            state["watch_dirs"],
            reset=args.reset_baseline,
            max_files=state["max_files"],
            ignore_patterns=state["ignore_patterns"],
            show_text_diffs=state["text_diffs"],
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except sqlite3.Error as error:
        print(
            style(
                tr(f"Datenbankfehler: {error}", f"Database error: {error}"),
                RED,
            ),
            file=sys.stderr,
        )
        sys.exit(1)
