# Watchman

*English documentation: [README.en.md](README.en.md)*

Ein interaktiver Sicherheits-Wächter auf Python-Basis (ohne externe Abhängigkeiten, zweisprachig **Deutsch / English**), der **Heimnetz-Check** und **Dateiänderungs-Tracker** mit **Sprachauswahl-Menü**, **animiertem Feuer-Banner** und **interaktiven Terminal-Seiten** vereint.

## Voraussetzungen

- Python 3.10 oder neuer (nur Standardbibliothek)
- `arp` für die Netzwerkliste
- Optionaler Ping-Sweep: `ping` und Netzwerkinformationen (`ip` unter Linux, `route`/`ifconfig` unter macOS, PowerShell unter Windows). Ohne verfügbare Netzwerkinformationen wird der Sweep übersprungen.

## Starten (mit interaktiven Seiten)

Im Projektverzeichnis ausführen:

```bash
cd /pfad/zu/watchman
python3 watchman.py
```

Beim Start erscheint ein formatiertes **Sprachauswahl-Menü** (`Deutsch` / `English`, steuerbar mit `↑`/`↓`, `[1/2]` und `Enter`; direkt überspringbar mit `--lang de` oder `--lang en`). Danach läuft ein kurzes **animiertes `WATCHMAN`-Feuer-Banner** (mit `Strg+C` überspringbar, jederzeit per `[B]` wiederholbar). Über die Navigationsleiste wechselst du direkt ohne Enter zwischen allen Seiten (`[1–6]`, `←`/`→`, `[M]` Menü, `[0]`/`[Q]` Beenden):

- **`[1]` Heimnetz-Check** – liest die **ARP-Tabelle** *(bekannte Geräte im lokalen Netzwerk)* und meldet unbekannte neue Geräte. *(Aktionen: `[R]` Neu scannen, `[P]` Ping ein/aus, `[N]` Gerätenamen vergeben, `[X]` Basis neu setzen)*
- **`[2]` Datei-Tracker** – vergleicht **Größe/Änderungszeit** *(Cache-Schnellprüfung)* sowie **SHA-256-Fingerabdrücke** für einen oder mehrere Ordner und meldet geänderte, neue oder gelöschte Dateien. *(Aktionen: `[R]` Neu, `[O]` Ordnerliste, `[G]` Ignorier-Muster, `[X]` Basis neu setzen)*
- **`[3]` Komplett-Check** – führt beide Checks nacheinander aus. *(Aktionen: `[R]` Neu scannen, `[P]` Ping, `[O]` Ordner)*
- **`[4]` Live-Überwachung** – läuft dauerhaft weiter und aktualisiert sich alle *N* Sekunden *(jederzeit per `1–6`/`←`/`→` umschaltbar; `Strg+C` kehrt im interaktiven Modus ins Menü zurück)*.
- **`[5]` Einstellungen** – überwachte Ordner (`[O]`), geschützte Ordner (`[C]`), Ping-Sweep (`[P]`), Scan-Ziel (`[N]`: automatisch, Interface oder IPv4-CIDR), Live-Intervall (`[I]`), Ignorier-Muster (`[G]`), Datei-Limit (`[L]`), Benachrichtigungen (`[A]`), Sprache (`[T]`), Vergleichsstand-Reset (`[X]`) und Banner (`[B]`). Einstellungen werden dauerhaft in SQLite (`watchman.db`) gespeichert.
- **`[6]` Verlauf** – protokolliert Alarme, IP-Wechsel, Dateiänderungen und Scan-Zusammenfassungen mit Zielnetz, Sweep-Status sowie Geräte-/Neugerätezahl. *(Aktionen: `[F]` Filter, `[S]` Textsuche, `[E]` Export als MD/JSON/CSV, `[R]` Aktualisieren, `[C]` Leeren)*
- **`[0]` Beenden** – kehrt sauber zur normalen Terminal-Ansicht zurück.

Neue Geräte und Dateiänderungen bleiben so lange markiert, bis der Vergleichsstand bewusst per **`[X]`** (oder `--reset-baseline`) bestätigt wird.

### Direkt per Befehl (ohne Menü)
- Einmalig auf Englisch: `python3 watchman.py --lang en --once`
- Einmalig beide Checks: `python3 watchman.py --once`
- Dauerüberwachung alle 30 Sek.: `python3 watchman.py --watch 30`
- Nur Heimnetz (mit Ping-Refresh): `python3 watchman.py --network --ping-subnet`
- Mehrere Ordner überwachen: `python3 watchman.py --files -d /pfad/eins -d /pfad/zwei`
- Mit Ignorier-Mustern & Limit: `python3 watchman.py --files --ignore "*.log,*.tmp" --max-files 1000`
- Ping-Sweep über ein bestimmtes Interface: `python3 watchman.py --interface en0`
- Ping-Sweep für ein manuelles IPv4-Subnetz: `python3 watchman.py --subnet 192.168.1.0/24`
- Logs datensparsam exportieren: `python3 watchman.py --export-logs md --redact --export-out /pfad/bericht.md`
- JSON-Ausgabe für Skripte/Cronjobs: `python3 watchman.py --once --json`
- Mit Live-Benachrichtigungen (macOS): `python3 watchman.py --watch 30 --notify`
- Vergleichsstand neu speichern: `python3 watchman.py --reset-baseline`
- macOS-Sicherheitsstatus nur lesend prüfen: `python3 watchman.py --security-audit`
- Sicherheitsbericht als JSON: `python3 watchman.py --security-audit --json`
- Ordnerberechtigungen im Bericht ergänzen: `python3 watchman.py --security-audit --protect-dir ~/Documents --protect-dir ~/Pictures`

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Hinweis

Nur im eigenen Netzwerk und für eigene Verzeichnisse verwenden. Vergleichsstände und Ereignis-Logs werden transaktionssicher in SQLite (`watchman.db`, Python-Standardbibliothek `sqlite3`) gespeichert; vorhandene Alt-Dateien (`known_devices.json`, `file_baseline.json`, `watchman_events.jsonl`) werden beim ersten Start automatisch übernommen. Datenbank und Standard-Exporte (`watchman.db*`, `watchman_export_*`) bleiben lokal und sind per `.gitignore` ausgeschlossen.

`--security-audit` prüft unter macOS lesend Firewall, FileVault und automatische Update-Prüfungen. Im Einstellungsmenü (`[5]` → `[C]`) kannst du geschützte Ordner dauerhaft hinzufügen oder entfernen; der Bericht prüft diese Auswahl automatisch. Wiederholtes `--protect-dir` ergänzt Ordner nur für den aktuellen Aufruf. Die begrenzte Ordnerprüfung untersucht Gruppen-/Andere-Schreibbits und erkennt ACL-Einträge; ACL-Rechte werden nicht effektiv ausgewertet und deshalb als „nicht ermittelbar“ gemeldet. Die Prüfung ändert keine Rechte. Der Audit installiert keine Updates und benötigt keine Administratorrechte. Exit-Code `0` bedeutet alle Prüfungen OK, `1` mindestens ein Befund mit Handlungsbedarf und `2` mindestens eine nicht ermittelbare oder nicht unterstützte Prüfung ohne Befund mit Handlungsbedarf.

Mit `--redact` werden Nachrichteninhalte in exportierten Ereignissen durch `[REDACTED]` ersetzt; Zeitstempel, Bereich und Stufe bleiben erhalten. Das Scan-Ziel (automatisch, Interface oder CIDR) wird in den Einstellungen gespeichert. `--interface` und `--subnet` überschreiben diese Auswahl nur für den aktuellen Aufruf. Ist ein gespeichertes Interface nicht verfügbar, zeigt Watchman einen Hinweis und verwendet die automatische Erkennung. Scan-Zusammenfassungen werden getrennt von Gerätealarmen gespeichert; die letzten 5.000 bleiben erhalten und erscheinen im Verlauf sowie im Export.
