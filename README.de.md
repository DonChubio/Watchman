# Watchman

*English documentation: [README.md](README.md)*

Ein interaktiver Sicherheits-Wächter auf Python-Basis (ohne externe Abhängigkeiten, zweisprachig **Deutsch / English**), der **Heimnetz-Check** und **Dateiänderungs-Tracker** mit **Sprachauswahl-Menü**, **animiertem Feuer-Banner** und **interaktiven Terminal-Seiten** vereint.

## Voraussetzungen

- Python 3.10 oder neuer (nur Standardbibliothek)
- `arp` für die Netzwerkliste
- Optionaler Ping-Sweep: `ping` und Netzwerkinformationen (`ip` unter Linux, `route`/`ifconfig` unter macOS, PowerShell unter Windows). Ohne verfügbare Netzwerkinformationen wird der Sweep übersprungen.
- Optionales ereignisbasiertes Datei-Monitoring: `python3 -m pip install watchdog` (ohne `watchdog` bleibt das reguläre Polling aktiv).

### Schnellinstallation (macOS)

Falls Homebrew noch fehlt, kannst du es zuerst mit dem offiziellen Installer installieren (optional):

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

Danach installiert dieser Befehl Python und Git, klont das Repository und startet Watchman:

```bash
brew install python git && git clone https://github.com/DonChubio/Watchman.git && cd Watchman/watchman-feature && python3 watchman.py
```

## Starten (mit interaktiven Seiten)

Im Projektverzeichnis ausführen:

```bash
cd /pfad/zu/watchman
python3 watchman.py
```

Beim Start erscheint ein formatiertes **Sprachauswahl-Menü** (`Deutsch` / `English`, steuerbar mit `↑`/`↓`, `[1/2]` und `Enter`; direkt überspringbar mit `--lang de` oder `--lang en`). Danach läuft ein kurzes **animiertes `WATCHMAN`-Feuer-Banner** (mit `Strg+C` überspringbar; in den Einstellungen per `[B]` wiederholbar). Der Hauptmenüpunkt `[B]` startet Watchman neu. Über die Navigationsleiste wechselst du direkt ohne Enter zwischen allen Seiten (`[1–6]`, `←`/`→`, `[M]` Menü, `[0]`/`[Q]` Beenden):

- **`[1]` Heimnetz-Check** – liest die **ARP-Tabelle** *(bekannte Geräte im lokalen Netzwerk)* und meldet unbekannte neue Geräte. *(Aktionen: `[R]` Neu scannen, `[P]` Ping ein/aus, `[N]` Gerätenamen vergeben, `[X]` Basis neu setzen)*
- **`[2]` Datei-Tracker** – vergleicht **Größe/Änderungszeit** *(Cache-Schnellprüfung)* sowie **SHA-256-Fingerabdrücke** für einen oder mehrere Ordner und meldet geänderte, neue oder gelöschte Dateien. Das Standardlimit beträgt **1.000.000 Dateien**. Unvollständige Scans wegen Lesefehlern oder Limitüberschreitung aktualisieren weder Baseline noch Löschalarme; letzter vollständiger Scan und Scan-Abdeckung werden angezeigt. Lange Scans zeigen eine Flammen-Ladeanimation. Im Datei-Tracker und Komplett-Check kannst du bei mindestens 10 Änderungen mit `[S]` die lange Dateiliste per Sweep-Animation überspringen; alle Details bleiben im Verlauf. Über `[O]` kannst du Ordner per Dateibrowser hinzufügen. *(Aktionen: `[R]` Neu, `[O]` Ordner, `[G]` Ignorier-Muster, `[X]` Basis neu setzen)*
- **`[3]` Komplett-Check** – führt beide Checks nacheinander aus. *(Aktionen: `[R]` Neu scannen, `[P]` Ping, `[O]` Ordner)*
- **`[4]` Live-Überwachung** – prüft Dateiänderungen alle 2 Sekunden oder ereignisbasiert (mit periodischem vollständigem Fallback-Scan) und das Netzwerk im eingestellten *N*-Sekunden-Intervall *(jederzeit per `1–6`/`←`/`→` umschaltbar; `Strg+C` kehrt im interaktiven Modus ins Menü zurück)*.
- **`[5]` Einstellungen** – überwachte Ordner (`[O]`) und geschützte Ordner (`[C]`) lassen sich per Dateibrowser auswählen. Dazu Ping-Sweep (`[P]`), Scan-Ziel (`[N]`: automatisch, Interface oder IPv4-CIDR), Netzwerkintervall (`[I]`), Ignorier-Muster (`[G]`), Datei-Limit (`[L]`), optionale begrenzte Text-Diffs (`[D]`), optionale Ereignisüberwachung (`[W]`), lokaler Integritätshinweis (`[J]`), Benachrichtigungen (`[A]`), Sprache (`[T]`), Vergleichsstand-Reset (`[X]`) und Banner (`[B]`). Einstellungen werden dauerhaft in SQLite (`watchman.db`) gespeichert.
- **`[6]` Verlauf** – protokolliert Alarme, IP-Wechsel, Dateiänderungen, Sicherheitsprüfungen und Scan-Zusammenfassungen. Benachrichtigungen werden je Scan gebündelt; aktive Alarme können einzeln mit `[A]` quittiert werden und bleiben bis zur nächsten Zustandsänderung quittiert. *(Aktionen: `↑`/`↓` Auswahl, `[A]` Alarm quittieren, `[F]` Filter, `[S]` Textsuche, `[E]` Export als MD/JSON/CSV, `[R]` Aktualisieren, `[C]` Leeren)*
- **`[0]` Beenden** – kehrt sauber zur normalen Terminal-Ansicht zurück.

Neue Geräte und Dateiänderungen bleiben so lange markiert, bis der Vergleichsstand bewusst per **`[X]`** (mit Vorschau und Bestätigung) oder per CLI mit `--reset-baseline --confirm-reset-baseline` ersetzt wird.

### Direkt per Befehl (ohne Menü)
- Einmalig auf Englisch: `python3 watchman.py --lang en --once`
- Einmalig beide Checks: `python3 watchman.py --once`
- Dauerüberwachung alle 30 Sek.: `python3 watchman.py --watch 30`
- Nur Heimnetz (mit Ping-Refresh): `python3 watchman.py --network --ping-subnet`
- Mehrere Ordner überwachen: `python3 watchman.py --files -d /pfad/eins -d /pfad/zwei`
- Mit Ignorier-Mustern & Limit: `python3 watchman.py --files --ignore "*.log,*.tmp" --max-files 1000`
- Begrenzte Diffs kleiner UTF-8-Textdateien: `python3 watchman.py --files --text-diffs`
- Nach Prüfung den aktuellen Zustand als vertrauenswürdig versiegeln: `python3 watchman.py --accept-integrity`
- Ping-Sweep über ein bestimmtes Interface: `python3 watchman.py --interface en0`
- Ping-Sweep für ein manuelles IPv4-Subnetz: `python3 watchman.py --subnet 192.168.1.0/24`
- Logs datensparsam exportieren: `python3 watchman.py --export-logs md --redact --export-out /pfad/bericht.md`
- JSON-Ausgabe für Skripte/Cronjobs: `python3 watchman.py --once --json`
- Mit Live-Benachrichtigungen (macOS): `python3 watchman.py --watch 30 --notify`
- Vergleichsstand zuerst unverändert vorschauen: `python3 watchman.py --preview-reset-baseline`
- Vorschau bestätigen und Vergleichsstand ersetzen: `python3 watchman.py --reset-baseline --confirm-reset-baseline`
- Ereignisbasierte Live-Dateiüberwachung aktivieren: Einstellungen `[W]` (benötigt optional `watchdog`)
- Autostart für macOS LaunchAgent oder Linux systemd-User-Service installieren/entfernen/prüfen: `python3 watchman.py --install-autostart`, `--remove-autostart` oder `--autostart-status`
- macOS-Sicherheitsstatus nur lesend prüfen: `python3 watchman.py --security-audit`
- Sicherheitsbefunde als macOS-Mitteilung senden: `python3 watchman.py --security-audit --notify`
- Sicherheitsbericht als JSON: `python3 watchman.py --security-audit --json`
- Ordnerberechtigungen im Bericht ergänzen: `python3 watchman.py --security-audit --protect-dir ~/Documents --protect-dir ~/Pictures`
- Anmeldeobjekte und LaunchAgents optional prüfen: `python3 watchman.py --security-audit --startup-audit`
- Startobjekt-Baseline nach eigener Prüfung neu setzen: `python3 watchman.py --security-audit --startup-audit --reset-startup-baseline`
- Nur lesende Auth- & Brute-Force-Anomalieprüfung: `python3 watchman.py --auth-audit`
- Auth-Prüfung gegen eigene Logdatei als JSON: `python3 watchman.py --auth-audit --auth-log /pfad/zur/auth.log --auth-window 300 --auth-threshold 5 --json`
- Dependency- & CVE-Prüfung über OSV.dev: `python3 watchman.py --dep-audit -d /pfad/zum/projekt`
- Manifest-Bestandaufnahme ohne OSV.dev-Abfrage: `python3 watchman.py --dep-audit --dep-offline -d /pfad/zum/projekt --json`
- Threat-Intel-Enrichment (lokale IOC-Liste oder AbuseIPDB/VirusTotal per Env-Key): `python3 watchman.py --threat-intel --ioc-file /pfad/zur/iocs.txt --json`
- Nur lesendes Privilege- & Permission-Audit: `python3 watchman.py --perm-audit -d /pfad/zum/projekt`
- Forensischen Incident-Triage-Snapshot erstellen (JSON oder Markdown): `python3 watchman.py --triage --triage-format md --redact`

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Hinweis

Nur im eigenen Netzwerk und für eigene Verzeichnisse verwenden. Vergleichsstände und Ereignis-Logs werden transaktionssicher in SQLite (`watchman.db`, Python-Standardbibliothek `sqlite3`) gespeichert; vorhandene Alt-Dateien (`known_devices.json`, `file_baseline.json`, `watchman_events.jsonl`) werden beim ersten Start automatisch übernommen. Datenbank, Integritätsdatei und Standard-Exporte (`watchman.db*`, `watchman_integrity.json`, `watchman_export_*`) bleiben lokal und sind per `.gitignore` ausgeschlossen.

`--security-audit` prüft unter macOS lesend Firewall, FileVault und automatische Update-Prüfungen und protokolliert Befunde lokal in `watchman.db`. Sicherheits- und Dateialarme senden eine macOS-Mitteilung, wenn die Benachrichtigungsoption `[A]` aktiv ist; `--notify` aktiviert sie für den aktuellen Aufruf. Im Einstellungsmenü (`[5]` → `[C]`) kannst du geschützte Ordner dauerhaft hinzufügen oder entfernen; der Bericht prüft diese Auswahl automatisch. Wiederholtes `--protect-dir` ergänzt Ordner nur für einen Aufruf. Die begrenzte Ordnerprüfung untersucht Gruppen-/Andere-Schreibbits und erkennt ACL-Einträge; ACL-Rechte werden nicht effektiv ausgewertet und deshalb als „nicht ermittelbar“ gemeldet.

Mit `--startup-audit` werden Anmeldeobjekte und LaunchAgents/Daemons optional inventarisiert. Der erste vollständige Lauf speichert eine lokale Baseline und meldet sie als „nicht ermittelbar“, damit du die Einträge prüfen kannst. Spätere Änderungen werden gemeldet und protokolliert; nach eigener Prüfung kannst du die Baseline mit `--reset-startup-baseline` neu setzen. Es werden keine Administrator- oder Full-Disk-Access-Rechte angefordert; nicht lesbare Bereiche bleiben als unvollständig markiert. Das Audit verändert keine macOS-Sicherheitseinstellungen und installiert keine Updates. Exit-Code `0` bedeutet alle Prüfungen OK, `1` mindestens ein Befund mit Handlungsbedarf und `2` mindestens eine nicht ermittelbare oder nicht unterstützte Prüfung ohne Befund mit Handlungsbedarf.

Mit `--auth-audit` (`anomaly_detector.py`, nur Standardbibliothek) prüft Watchman Authentifizierungs-Logs lesend unter macOS (`log show`), Linux (`/var/log/auth.log`, `/var/log/secure` bzw. `journalctl`), Windows (Security Event Log `4625`/`4624`) oder aus einer eigenen Datei per `--auth-log`. Sliding-Window-Zähler (`--auth-window`, `--auth-threshold`, `--auth-lookback`) erkennen Brute-Force-Bursts, Password-Spraying sowie erfolgreiche Logins nach Fehlversuchen und korrelieren diese mit kürzlichen Dateiänderungs-Alarmen aus `watchman.db`. Befunde werden dedupliziert unter dem Verlaufsfilter **Auth / Anomalien** gespeichert (`0` = keine Befunde, `1` = Befunde erkannt, `2` = Log nicht lesbar/nicht unterstützt).

Mit `--dep-audit` (`dependency_auditor.py`, nur Standardbibliothek) sucht Watchman in überwachten Ordnern nach `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `package-lock.json`, `package.json` und `Cargo.lock` (ohne `.git`, `node_modules`, `.venv` usw.) und prüft gepinnte Pakete über die kostenlose, keyfreie [OSV.dev](https://osv.dev/)-API auf bekannte CVEs und Fix-Versionen. Ungepinnte Abhängigkeiten werden getrennt gezählt. Mit `--dep-offline` werden nur die Manifeste ohne Netzzugriff ausgewertet. Befunde werden dedupliziert unter dem Verlaufsfilter **Abhängigkeiten** gespeichert (`0` = keine bekannten Schwachstellen, `1` = Schwachstellen gefunden, `2` = API-/Lesefehler).

Mit `--threat-intel` (`threat_intel.py`, nur Standardbibliothek) reichert Watchman öffentliche IPs, Domains und SHA-256-Hashes (aus Ereignissen, per `--ti-ip`/`--ti-domain`/`--ti-hash` oder opt-in `--ti-include-hashes`) gegen eine lokale Offline-IOC-Liste (`--ioc-file`), **AbuseIPDB v2** (`ABUSEIPDB_API_KEY`) und **VirusTotal v3** (`VT_API_KEY`) an. Private/lokale IPs werden vor jeder externen Abfrage übersprungen, API-Keys kommen ausschließlich aus Umgebungsvariablen und Ergebnisse werden 24 h in `watchman.db` (`threat_intel_cache`) gecached (`0` sauber, `1` Treffer, `2` kein Feed/Fehler).

Mit `--perm-audit` (`permission_audit.py`, nur Standardbibliothek) prüft Watchman sensible Dateien/Keys (`~/.ssh`, `~/.gnupg`, `~/.aws/credentials`, `~/.kube/config`, `~/.netrc`), weltweit beschreibbare Einträge und SUID/SGID-Binaries in gescannten Ordnern, `PATH`-Hygiene sowie Benutzer-Cronjobs (macOS/Linux) bzw. geplante Aufgaben aus beschreibbaren Pfaden (Windows) – rein lesend ohne Admin-Anforderung (`0` OK, `1` Befunde).

Mit `--triage` (`incident_triage.py`, nur Standardbibliothek) erstellt Watchman einen zeitgestempelten, rein lesenden Forensik-Snapshot (Host-Infos, laufende Prozesse, Netzwerkverbindungen/Sockets, letzte Logins und aktive Watchman-Alarme) als JSON oder Markdown (`--triage-format md`, optional `--triage-out` und `--redact`) inklusive SHA-256-Prüfsumme. Triage-Dateien (`watchman_triage_*`) bleiben lokal und sind per `.gitignore` ausgeschlossen.

Mit `--redact` werden Nachrichteninhalte in exportierten Ereignissen durch `[REDACTED]` ersetzt; Zeitstempel, Bereich und Stufe bleiben erhalten. Das Scan-Ziel (automatisch, Interface oder CIDR) wird in den Einstellungen gespeichert. `--interface` und `--subnet` überschreiben diese Auswahl nur für den aktuellen Aufruf. Ist ein gespeichertes Interface nicht verfügbar, zeigt Watchman einen Hinweis und verwendet die automatische Erkennung. Scan-Zusammenfassungen werden getrennt von Gerätealarmen gespeichert; die letzten 5.000 bleiben erhalten und erscheinen im Verlauf sowie im Export. Die Live-Überwachung prüft Dateiänderungen standardmäßig alle 2 Sekunden (Metadaten-Scan, keine Blockierung); Netzwerkprüfungen bleiben beim gewählten Intervall.

Mit aktivierten Text-Diffs speichert Watchman nur erkannte UTF-8-Textdateien bis 16 KiB in der lokalen Datenbank; angezeigte Diffs sind auf 12 Zeilen begrenzt. Dateiinhalte werden nicht in Ereignis-Logs geschrieben. Ereignisbasierte Live-Überwachung nutzt optional `watchdog`; ohne Paket wird weiterhin alle 2 Sekunden gepollt, mit Paket erfolgt zusätzlich alle 60 Sekunden ein vollständiger Fallback-Scan. Der Autostart nutzt einen benutzerspezifischen macOS LaunchAgent oder Linux systemd-User-Service und lässt sich mit `--remove-autostart` rückgängig machen. Der Integritätshinweis vergleicht einen Baseline-Digest in SQLite mit `watchman_integrity.json` und erkennt einfache Änderungen oder fehlende Dateien. Er ist ausdrücklich best-effort: Wer Datenbank und Sidecar gemeinsam ändern kann, kann den Hinweis umgehen. Nach einer Prüfung kannst du den aktuellen Zustand mit `[J]` oder `--accept-integrity` neu versiegeln.
