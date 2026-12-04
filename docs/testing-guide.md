# Testleitfaden

Vorgehen: strikt TDD (Red, Green, Refactor), vor Fertigmeldung `dotnet build -warnaserror` und `dotnet test`. Tests steuern nie den echten `FileSystemWatcher` an; jede Windows-API steht hinter einem Interface mit Fake.

## 1. Testmatrix

| Suite | Pfad | Inhalt | Läuft auf |
|---|---|---|---|
| Shared | `src/windows/tests/SmbFileAuditMonitor.Shared.Tests` | Correlation-Engine (`CollectionEngine/`: Aktionsdekodierung, Coalescing, Korrelation, Deduplizierung, Pfadnormalisierung, Verschiebeerkennung), Spool, Scrubber, Abgleich, Ledger, Pseudonymisierung/Datenschutz, Telemetrie, Wiederherstellung | macOS, Linux (`net10.0`) |
| WatcherService | `.../SmbFileAuditMonitor.WatcherService.Tests` | Hosting, Pfade, Secret-Store, Freigaben, Quellen | macOS (kompiliert `net10.0-windows`; Windows-Adapter nur gefakt) |
| WebApp | `.../SmbFileAuditMonitor.WebApp.Tests` | Authentifizierung, Ereignisse, Ledger, ML, Betrieb, Datenschutz, Server, Einstellungen, Layout und Theme-CSS (inkl. Kontrastprüfung WCAG AA 4,5:1) | macOS, Linux |
| ML | `.../SmbFileAuditMonitor.ML.Tests` | Anomalieerkennung | macOS, Linux |
| Integration | `.../SmbFileAuditMonitor.IntegrationTests` | echtes SQL Server 2022 (Testcontainers): Ledger, Prozeduren, Rollenrechte des Watchers, Migrationen, Spool-zu-Ledger, Datenschutz, Dead-Letter, Einstellungen, Server | Docker auf util02 |
| Pester | `src/windows/deploy/tests` | Installationsskripte (alle Windows-Befehle gemockt) | `pwsh` auf macOS und in CI |
| E2E | `.../SmbFileAuditMonitor.E2ETests` | Browser-E2E (Playwright/Chromium) und axe (WCAG 2.1 AA) aller Seiten, Last-Rauchtests (NBomber, SignalR), Unit-Tests der Lastauswertung | Docker auf util02 (lokal), Job `e2e` in CI; fern gegen eine bereitgestellte Instanz |
| Last | `.../SmbFileAuditMonitor.LoadTests` | Konsolenwerkzeug: API-Last, Watcher-Durchsatz, Soak, Ressourcen-Probe (Abschnitt 6) | macOS (API-Last), util01 als self-contained `win-x64` (Durchsatz, Soak) |

## 2. Befehle

```bash
dotnet build src/windows/SmbFileAuditMonitor.sln -warnaserror
dotnet test src/windows/tests/SmbFileAuditMonitor.Shared.Tests
dotnet test src/windows/tests/SmbFileAuditMonitor.WebApp.Tests
dotnet test --filter "FullyQualifiedName~CorrelatorTests" src/windows/tests/SmbFileAuditMonitor.Shared.Tests
pwsh -NoProfile -Command 'Invoke-Pester -Path src/windows/deploy/tests -Output Detailed'
```

## 3. Integrationstests (Testcontainers)

Immer auf dem Docker-Dienst von util02 (amd64), nie lokal:

```bash
source src/windows/tools/util02-docker.sh      # SSH-Tunnel des Docker-Sockets; setzt DOCKER_HOST und TESTCONTAINERS_HOST_OVERRIDE
dotnet test src/windows/tests/SmbFileAuditMonitor.IntegrationTests
```

Voraussetzung: `ssh util02` funktioniert (Schlüssel `~/.ssh/id_util02_docker`). Die Fixtures starten `mcr.microsoft.com/mssql/server:2022-latest`, führen `src/windows/sql/init-database.sql` und die Migrationen aus und prüfen u. a. Ledger-Verhalten (append-only), Idempotenz über `EventKey`, Rechte von `role_watcher`, die Spool-zu-Ledger-Kette (`SpoolToLedgerTests`) und die Ledger-Verifikation (`SqlLedgerVerifierTests`, `LedgerEndToEndTests`).

## 4. Datenschutz-Tests

Zusammengefasst in `Shared.Tests/Privacy` (Pseudonymisierung, Identitätsauflösung, Auskunftsexport, Retention, verschlüsselter Identitätspuffer), `WebApp.Tests/Privacy` und `IntegrationTests/SqlPrivacyTests` sowie `SqlDataSubjectStoreTests`. Eine eigene, vollständige DSGVO-Testliste mit CI-Erzwingung gibt es nicht; die Tests laufen als Teil der normalen Suiten.

## 5. CI

`.gitlab-ci.yml` auf dem Runner `util02-docker` (Tag `util02`), Image `mcr.microsoft.com/dotnet/sdk:10.0`:

1. `build`: `dotnet build src/windows/SmbFileAuditMonitor.sln -warnaserror`.
2. `test`: alle Testprojekte außer Integrations-, E2E- und Lasttests, mit Coverlet-Abdeckung, JUnit- und TRX-Berichten.
3. `pester`: Pester 5.6.1 über `src/windows/deploy/tests`.
4. `integration`: Integrationstests über den Docker-Socket von util02 (Ryuk aus, Aufräumen per `after_script`, Wiederholung höchstens 2-mal, Zeitlimit 30 Minuten).
5. `e2e`: E2E-Suite wie unten (Abschnitt 6.1); installiert Chromium samt Systembibliotheken selbst (`E2E_INSTALL_DEPS=true`, Browser im Cache `.playwright/`), Screenshots, axe- und Lastberichte unter `TestResults/e2e/` als Artefakte, Zeitlimit 40 Minuten.

Eine Pipeline für Merge Requests läuft nie aus Forks. Eine Mindestabdeckung ist nicht erzwungen; die Abdeckung wird nur ausgewiesen. Merge nur mit grüner Pipeline.

## 6. E2E, Barrierefreiheit, Last und Soak (Issue #36)

### 6.1 Browser-E2E und axe

```bash
source src/windows/tools/util02-docker.sh
dotnet test src/windows/tests/SmbFileAuditMonitor.E2ETests            # lokal: SQL per Testcontainers, WebApp in-process
```

Lokal (und in CI) startet die Suite SQL Server 2022 auf util02, spielt `init-database.sql` ein, legt Testdaten an (`SeedData`: zwei Server, einer offline; zwei Freigaben; 30 Ereignisse mit Scores; Dead-Letter; Abgleichsläufe; ein Subjekt mit Klaridentität, die auf keiner Seite erscheinen darf) und startet die WebApp mit `WebApplicationFactory` auf echtem Kestrel-Port (Umgebung `Production`, Fake-LDAP). Chromium installiert die Suite beim ersten Lauf selbst.

Entscheidungen:

- **Anmeldung im Browser:** Negotiate ist ohne Domäne nicht verfügbar. Lokal meldet sich der Browser deshalb mit einem JWT aus `/api/auth/login` an; das Token wird per Playwright-Route nur an die eigene Herkunft gesendet (wie eine ambiente Anmeldung; nie an CDNs). WebSockets laufen nicht über Routen; SignalR fällt dann auf Server-Sent Events bzw. Long Polling zurück.
- **Rate-Limit:** Lokal ist das API-Limit je Client-IP angehoben, damit die Last die Anwendung misst. Im Lab bleibt die Produktionskonfiguration unverändert; das Lab-Lastprofil bleibt unter 10 Anfragen/s je IP.
- **axe:** WCAG 2.1 A/AA auf allen Seiten in dunklem und hellem Schema. Kritische Befunde brechen den Test (Abnahmekriterium #36); ernste werden protokolliert und als `axe-<seite>-<schema>.json` abgelegt.
- **Defekte anderer Bereiche** werden als Issue erfasst und der betroffene Test mit `Skip = "Defekt #NN ..."` markiert, bis der Fix gemergt ist; danach Skip entfernen.

Abgedeckt: Anmeldung (ohne Anmeldung 401, falsche Zugangsdaten 401, ohne berechtigte Gruppe 403, Auditor liest, darf nicht verwalten), Ereignisprotokoll (Liste, Details per Tastatur, keine Klaridentität), Filter (Aktion, Server, Freigabe, Zurücksetzen), Live-Aktualisierung (neue Ledger-Zeile erscheint ohne Neuladen, Ansage in der Live-Region), Server (Offline rot markiert), Freigaben, Dead-Letter (Zähler, Statusfilter, Admin-Aktionen), Abgleich (Abdeckung, fehlgeschlagener Lauf), Dashboard/ML-Kennzahlen, Navigationsziele, Skriptfehler, Sprunglink, Schema-Umschalter.

Fernmodus gegen eine bereitgestellte Instanz (Zugangsdaten nur aus der Umgebung):

| Variable | Bedeutung |
|---|---|
| `E2E_BASE_URL` | Basis-URL der Konsole; gesetzt = Fernmodus (datenabhängige Prüfungen werden übersprungen) |
| `E2E_USER`, `E2E_PASSWORD` | Kennung mit Admin-Rolle |
| `E2E_AUTH` | `windows` (Standard, Negotiate/NTLM im Browser) oder `jwt` |
| `E2E_IGNORE_HTTPS_ERRORS` | `true` nur im Lab mit eigener CA |
| `E2E_SHARE_DIR` | optional: eingehängter Ordner der Freigabe, um ein Live-Ereignis auszulösen |
| `E2E_ARTIFACTS` | Ablage für Screenshots und Berichte |

### 6.2 Lastwerkzeug

`src/windows/tests/SmbFileAuditMonitor.LoadTests` (Konsolenanwendung, NBomber 6.7). Passwörter und SQL-Verbindung nur über `LOAD_PASSWORD` bzw. `LOAD_SQL`, nie in der Befehlszeile. Jeder Lauf schreibt `report.md`/`report.json` (bei `api` zusätzlich NBomber-HTML) und endet mit Exitcode 0 (bestanden) oder 1.

```bash
# API-Last (REST + SignalR-Aufbau) gegen eine Instanz
dotnet run --project src/windows/tests/SmbFileAuditMonitor.LoadTests -- api --url https://konsole/ --user <admin> --profile lab --duration 10m

# Watcher-Durchsatz und Soak: auf dem Dateiserver, self-contained
dotnet publish src/windows/tests/SmbFileAuditMonitor.LoadTests -c Release -r win-x64 --self-contained true -o out/loadtests
#   dort:  SmbFileAuditMonitor.LoadTests.exe throughput --share \\SERVER\freigabe --rate 100 --duration 10m
#          SmbFileAuditMonitor.LoadTests.exe soak --share \\SERVER\freigabe --rate 100 --duration 2h \
#               --process SmbFileAuditMonitor.WatcherService --process w3wp --spool <Datenverzeichnis>\spool.db
```

- `api`: Szenarien `rest_events` (Ereignisprotokoll mit wechselnden Filtern), `rest_console` (Server, Freigaben, ML-Zusammenfassung, Ledger-Status, Dead-Letter, Abgleich, `/api/me`), `hub_connect` (negotiate, Verbindung, `SubscribeToAll`, Abbau). Profile: `ci` 40+40/s und 2 Hub-Aufbauten/s für 30 s; `lab` 4+4/s und 0,5/s für 10 min (unter dem Produktionslimit von 600/min je IP).
- `throughput`: erzeugt im Laufordner `<freigabe>\_lasttest\<lauf-id>` je Datei Create (1 KiB), nach 3 s Update (Anhängen), nach weiteren 3 s Delete (Abstand größer als das Coalescing-Fenster von 750 ms), gleichmäßig verteilt auf die Zielrate in Ledger-Ereignissen/s, 500 Dateien je Unterordner. Danach wartet es, bis alle erwarteten Zeilen im Ledger sind (höchstens `--drain`, Standard 10 min), gleicht über Pfad und Aktion ab (verloren, doppelt, zusätzlich) und misst die Latenz Operation → `IngestTime`, korrigiert um den gemessenen Uhrversatz zur SQL-Uhr. Anschließend wird der Laufordner gelöscht (`--keep` behält ihn).
- `soak`: wie `throughput`, zusätzlich alle 60 s Private Bytes und Handles der angegebenen Prozesse sowie die Spool-Tiefe (`SELECT COUNT(*) FROM Spool` in `spool.db`, nur lesend) als `samples.jsonl`. Wachstum = Median der letzten fünf gegen Median der ersten fünf Messpunkte nach 15 min Aufwärmen.
- `probe`: ein Messpunkt als JSON.

### 6.3 Schwellwerte (bestanden/nicht bestanden)

| Prüfung | Grenze | Begründung |
|---|---|---|
| REST-Latenz p95 / p99 | ≤ 500 ms / ≤ 1500 ms | Bedienbarkeit der Konsole |
| REST-Fehlerquote | ≤ 0,1 % | 429 zählt als Fehler; das Lab-Profil bleibt unter dem Limit |
| SignalR-Zustellung p95 | ≤ 3 s | Tail-Intervall 1 s + Settle 1 s + Übertragung |
| SignalR verloren / doppelt | 0 / 0 | je Client und Ereignis |
| Ledger verloren / doppelt | 0 / 0 | Ledger ist Beweismittel |
| Ledger-Latenz p95 / p99 | ≤ 10 s / ≤ 30 s | Korrelationsfrist und Batch-Schreiben |
| Erzeugte Rate | ≥ 95 % des Ziels | sonst ist die Last nicht nachgewiesen |
| Spool-Tiefe max / am Ende | ≤ 1000 / 0 | „Spool bleibt nahe leer“ (#36) |
| Speicherwachstum je Prozess (Watcher, w3wp) | ≤ 20 % | nach 15 min Aufwärmen, Mediane |
| Handle-Wachstum je Prozess | ≤ 10 % | wie oben |

Soak-Profil im Lab: 100 Ereignisse/s auf einem Server (Spec Component 13) für 2 h, parallel API-Last `lab`.

### 6.4 Messergebnisse

Lokal/CI (2026-12-03, Mac → WebApp in-process, SQL Server im Container auf util02):

| Lauf | Ergebnis |
|---|---|
| E2E-Suite | 51 Tests; grün bis auf die wegen #72/#73 übersprungenen |
| axe | 14 Seiten/Schemata: 0 kritische Befunde; je Seite 2 ernste am Ledger-Badge (#74) |
| API-Last CI (80 Anfragen/s, 30 s, 2400 Anfragen) | p50/p95/p99 6 / 18–28 / 42–48 ms; `rest_events` 0 Fehler; `rest_console` 172 Fehler = alle `/api/ml/summary` (500, #72); Hub-Aufbau p95 6–22 ms, 0 Fehler |
| Ledger → SignalR (2000 Ereignisse mit 100/s an 20 Clients) | 40 000 Zustellungen, 0 verloren, 0 doppelt; Latenz p50/p95/p99 1491 / 2036 / 2294 ms |

Gefundene Defekte: #72 (Dashboard: `/api/ml/summary` 500, Chart.js mit falschem SRI blockiert, Live-Feed nicht funktionsfähig, `serversOnline` zählt alle Server), #73 (Navigation `/ML`, `/Privacy` 404), #74 (axe „serious“ am Ledger-Badge).

Lab (util01, Produktionsbedingungen): siehe Abschnitt 6.5.

### 6.5 Lab (util01)

Stand 2026-12-04, Lab-Installation (util01, Watcher und Web-App auf demselben Host). Der Generator läuft als Prozess auf util01 gegen `\\UTIL01\folderwatcher\_lasttest` (je Datei Create, Update, Delete); der Abgleich läuft vom Mac gegen das Lab-Ledger (`LoadTests generate` / `verify`).

| Lauf | Ops | verloren | doppelt | Latenz p95 / p99 | Spool max / Ende | Speicher / Handles Watcher |
|---|---|---|---|---|---|---|
| 20/s, 2 min | 2400 | 0 | 0 | 4,3 s / 5,1 s | – | – |
| tp100: 100/s, 10 min | 60000 | 0 | 0 | 7,9 s / 10,6 s | 1346 (Grenze 1000: FEHLER) / 0 | zu kurz für Auswertung |
| Soak: 100/s, 2 h | 720000 | 0 | 11 | 4,3 s / 4,9 s | 224 / 0 | 141 bis 445 MiB (Sägezahn), Handles 586 auf 568 |

- Doppelte im Soak: 11 Paare Matched/NoFsEvent plus NoSubject (Nachzügler), Issue #80. Reconciled-Duplikate seit 2026-12-03: keine.
- Speicherwachstum Watcher 162 % (Grenze 20 %) und Spool-Spitze im tp100: Issue #81. w3wp: +6,5 % Speicher, Handles -0,6 %.
- Nicht ausgeführt: E2E mit Anmeldung und API-Last im Lab (blockiert durch #78: kein Benutzer mit Rolle und UPN).
