# Watchman

*German documentation: [README.de.md](README.de.md)*

An interactive, zero-dependency Python security watcher (bilingual **English / Deutsch**) combining a **home network check** and a **file integrity tracker** with a **language selector menu**, an **animated fire banner**, and **interactive terminal pages**.

**Languages:** Watchman's interface is available in English and German. Choose a language at startup or pass `--lang en` / `--lang de`.

## Requirements

- Python 3.10 or newer (standard library only)
- `arp` for the network inventory
- Optional ping sweep: `ping` and network information tools (`ip` on Linux, `route`/`ifconfig` on macOS, PowerShell on Windows). The sweep is skipped if subnet information is unavailable.
- Optional event-based file monitoring: `python3 -m pip install watchdog` (regular polling remains active without `watchdog`).

### Quick Install (macOS)

If Homebrew is not installed yet, you can optionally install it first with the official installer:

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

Then this command installs Python and Git, clones the repository, and starts Watchman:

```bash
brew install python git && git clone https://github.com/DonChubio/Watchman.git && cd Watchman/watchman-feature && python3 watchman.py
```

## Getting Started

Run inside the project folder:

```bash
cd /path/to/watchman
python3 watchman.py
```

On startup, a formatted **language selection menu** lets you pick `Deutsch` or `English` (navigate with `↑`/`↓`, `[1/2]`, and `Enter`, or skip straight via `--lang en` / `--lang de`). Afterward, a short **animated `WATCHMAN` fire banner** plays (`Ctrl+C` skips it; `[B]` in Settings replays it). The main-menu `[B]` restarts Watchman. Switch directly between pages with a single keypress (`[1–6]`, `←`/`→`, `[M]` Menu, `[0]`/`[Q]` Exit):

- **`[1]` Network Check** – reads the **ARP table** *(known devices on your local network)* and flags unknown new devices. *(Actions: `[R]` Scan, `[P]` Ping on/off, `[N]` Name device, `[X]` Reset baseline)*
- **`[2]` File Tracker** – checks **file size & modification time** *(fast cache pre-check)* plus **SHA-256 hashes** across one or more folders and reports modified, new, or deleted files. The default limit is **1,000,000 files**. Incomplete scans caused by unreadable entries or the limit do not update baselines or deletion alerts; coverage and the last complete scan are shown. Long scans show a flame loading animation. In File Tracker and Full Check, when at least 10 changes are found, press `[S]` to skip the long file list with a sweep animation; all details remain in History. Add folders through the file browser with `[O]`. *(Actions: `[R]` Scan, `[O]` Folders, `[G]` Ignore patterns, `[X]` Reset baseline)*
- **`[3]` Full Check** – runs both checks together. *(Actions: `[R]` Scan again, `[P]` Ping, `[O]` Folders)*
- **`[4]` Live Watch** – checks file changes every 2 seconds or event-based (with periodic full fallback scans) and the network at the configured *N*-second interval *(switch tabs anytime via `1–6`/`←`/`→`; `Ctrl+C` returns to the menu in interactive mode)*.
- **`[5]` Settings** – choose watched folders (`[O]`) and protected folders (`[C]`) with the file browser. Also includes ping sweep (`[P]`), scan target (`[N]`: automatic, interface, or IPv4 CIDR), network interval (`[I]`), ignore patterns (`[G]`), file limit (`[L]`), optional bounded text diffs (`[D]`), optional event monitoring (`[W]`), local integrity warning (`[J]`), notifications (`[A]`), language (`[T]`), baseline reset (`[X]`), and banner (`[B]`). Settings persist in SQLite (`watchman.db`).
- **`[6]` History** – logs alerts, IP changes, file events, security audits, and scan summaries. Notifications are grouped per scan; active alerts can be acknowledged individually with `[A]` and remain acknowledged until the next state change. *(Actions: `↑`/`↓` Select, `[A]` Acknowledge alert, `[F]` Filter, `[S]` Search, `[E]` Export MD/JSON/CSV, `[R]` Refresh, `[C]` Clear)*
- **`[0]` Exit** – cleanly restores the normal terminal screen.

New devices and file changes remain flagged until you explicitly replace the baseline via **`[X]`** (with preview and confirmation) or the CLI command `--reset-baseline --confirm-reset-baseline`.

### Direct CLI Usage (no menu)
- Run once in English: `python3 watchman.py --lang en --once`
- Live watch every 30 sec: `python3 watchman.py --watch 30`
- Network check with ping sweep: `python3 watchman.py --network --ping-subnet`
- Watch multiple folders: `python3 watchman.py --files -d /path/one -d /path/two`
- Ignore patterns & file limit: `python3 watchman.py --files --ignore "*.log,*.tmp" --max-files 1000`
- Bounded diffs for small UTF-8 text files: `python3 watchman.py --files --text-diffs`
- After review, trust and seal the current state: `python3 watchman.py --accept-integrity`
- Ping sweep on a specific interface: `python3 watchman.py --interface en0`
- Ping sweep for a manual IPv4 subnet: `python3 watchman.py --subnet 192.168.1.0/24`
- Export logs with message redaction: `python3 watchman.py --export-logs md --redact --export-out /path/report.md`
- JSON output for scripts/cron: `python3 watchman.py --once --json`
- With live notifications (macOS): `python3 watchman.py --watch 30 --notify`
- Preview baseline reset without changes: `python3 watchman.py --preview-reset-baseline`
- Confirm the preview and reset baselines: `python3 watchman.py --reset-baseline --confirm-reset-baseline`
- Enable event-based live file monitoring: Settings `[W]` (optional `watchdog` required)
- Install/remove/check a macOS LaunchAgent or Linux systemd user service: `python3 watchman.py --install-autostart`, `--remove-autostart`, or `--autostart-status`
- Read-only macOS security check: `python3 watchman.py --security-audit`
- Send security findings as macOS notifications: `python3 watchman.py --security-audit --notify`
- Security report as JSON: `python3 watchman.py --security-audit --json`
- Include folder permissions: `python3 watchman.py --security-audit --protect-dir ~/Documents --protect-dir ~/Pictures`
- Optionally audit login items and LaunchAgents: `python3 watchman.py --security-audit --startup-audit`
- Reset the startup-item baseline after review: `python3 watchman.py --security-audit --startup-audit --reset-startup-baseline`
- Read-only auth & brute-force anomaly audit: `python3 watchman.py --auth-audit`
- Auth audit against a custom log file as JSON: `python3 watchman.py --auth-audit --auth-log /path/to/auth.log --auth-window 300 --auth-threshold 5 --json`
- Dependency / CVE audit via OSV.dev: `python3 watchman.py --dep-audit -d /path/to/project`
- Offline manifest inventory without querying OSV.dev: `python3 watchman.py --dep-audit --dep-offline -d /path/to/project --json`
- Threat-Intel enrichment (local IOC file or AbuseIPDB/VirusTotal env keys): `python3 watchman.py --threat-intel --ioc-file /path/to/iocs.txt --json`
- Read-only privilege & permission audit: `python3 watchman.py --perm-audit -d /path/to/project`
- Capture a forensic incident-triage snapshot (JSON or Markdown): `python3 watchman.py --triage --triage-format md --redact`

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Notice

Use only on your own network and your own directories. Baselines and event logs are stored transaction-safely in SQLite (`watchman.db`, Python stdlib `sqlite3`); any existing legacy files (`known_devices.json`, `file_baseline.json`, `watchman_events.jsonl`) are migrated automatically on first run. The database, integrity sidecar, and default exports (`watchman.db*`, `watchman_integrity.json`, `watchman_export_*`) stay local and are excluded via `.gitignore`.

`--security-audit` checks the macOS firewall, FileVault, and automatic update checks, and stores findings locally in `watchman.db`. Security and file alerts send a macOS notification when Settings (`[A]`) is enabled; `--notify` enables notifications for the current invocation. Add or remove persistent protected folders in Settings (`[5]` → `[C]`); the audit includes them automatically. Repeated `--protect-dir` options add folders for one invocation only. The bounded folder check inspects group/other write bits and detects ACL entries, but does not calculate effective ACL permissions; folders with ACLs are therefore reported as unknown.

`--startup-audit` optionally inventories login items and LaunchAgents/Daemons. The first complete run saves a local baseline and reports it as unknown so you can review the entries. Later changes are reported and logged; after reviewing them, you can reset the baseline with `--reset-startup-baseline`. Watchman does not request administrator or Full Disk Access; unreadable areas remain marked incomplete. The audit does not change macOS security settings or install updates. Exit code `0` means all checks passed, `1` means at least one finding needs attention, and `2` means at least one check could not be determined or is unsupported and no finding needs attention.

`--auth-audit` (`anomaly_detector.py`, stdlib-only) inspects authentication logs read-only across macOS (`log show`), Linux (`/var/log/auth.log`, `/var/log/secure`, or `journalctl`), Windows (Security Event Log IDs `4625`/`4624`), or any custom file passed via `--auth-log`. It uses sliding-window counters (`--auth-window`, `--auth-threshold`, `--auth-lookback`) to flag brute-force bursts, password spraying, and logins succeeding after repeated failures, and correlates them with recent file-integrity alerts stored in `watchman.db`. Findings are logged and deduplicated under the History filter **Auth / Anomalies** (`0` = no findings, `1` = findings detected, `2` = log unreadable/unsupported).

`--dep-audit` (`dependency_auditor.py`, stdlib-only) discovers `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `package-lock.json`, `package.json`, and `Cargo.lock` inside watched folders (skipping `.git`, `node_modules`, `.venv`, etc.) and queries the keyless [OSV.dev](https://osv.dev/) batch API for known vulnerabilities and fix versions. Unpinned dependencies are counted separately. Use `--dep-offline` to parse manifests without making network requests. Findings are stored and deduplicated under the History filter **Dependencies** (`0` = no known vulnerabilities, `1` = vulnerabilities found, `2` = API/read error).

`--threat-intel` (`threat_intel.py`, stdlib-only) enriches public IPs, domains, and SHA-256 hashes (from Watchman events, `--ti-ip`/`--ti-domain`/`--ti-hash`, or opt-in `--ti-include-hashes`) against a local offline IOC blocklist (`--ioc-file`), **AbuseIPDB v2** (`ABUSEIPDB_API_KEY`), and **VirusTotal v3** (`VT_API_KEY`). Private/local/reserved IPs are skipped before any external call, API keys are read from environment variables only, and results are cached for 24 hours in `watchman.db` (`threat_intel_cache`). Exit codes: `0` clean, `1` suspicious/malicious hit, `2` no feed configured or API error.

`--perm-audit` (`permission_audit.py`, stdlib-only) checks sensitive dotfiles/keys (`~/.ssh`, `~/.gnupg`, `~/.aws/credentials`, `~/.kube/config`, `~/.netrc`), world-writable entries and SUID/SGID binaries inside scanned folders, `PATH` hygiene, and user cronjobs (macOS/Linux) or scheduled tasks running from user-writable folders (Windows). Strictly read-only, never requests elevation (`0` ok, `1` findings).

`--triage` (`incident_triage.py`, stdlib-only) captures a timestamped read-only forensic snapshot (host info, running processes, network connections/sockets, recent logins, and recent Watchman alerts), writes JSON or Markdown (`--triage-format md`, optional `--triage-out` and `--redact`), and prints a SHA-256 integrity digest. Triage files (`watchman_triage_*`) remain local and are ignored via `.gitignore`.

`--redact` replaces exported event messages with `[REDACTED]` while keeping timestamps, scope, and level. The scan target (automatic, interface, or CIDR) is persisted in Settings. `--interface` and `--subnet` override the saved target for the current invocation only. If a saved interface is unavailable, Watchman warns and falls back to automatic detection. Scan summaries are stored separately from device alerts; the latest 5,000 are retained and included in History and exports. Live Watch polls file metadata every 2 seconds by default (detection only, no blocking); network checks keep their configured interval.

When text diffs are enabled, Watchman stores only recognized UTF-8 text files up to 16 KiB in the local database; displayed diffs are capped at 12 lines. File contents are never written to event logs. Event-based live monitoring optionally uses `watchdog`; without it, Watchman polls every 2 seconds, and with it, also runs a full fallback scan every 60 seconds. Autostart uses a per-user macOS LaunchAgent or Linux systemd user service and can be undone with `--remove-autostart`. The integrity warning compares a baseline digest in SQLite with `watchman_integrity.json` and can flag simple edits or missing files. It is best-effort only: anyone able to alter both the database and sidecar can bypass it. After review, reseal the current state with `[J]` or `--accept-integrity`.
