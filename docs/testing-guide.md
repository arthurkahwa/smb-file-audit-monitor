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

Nicht vorhanden: Playwright-E2E-Tests, axe-Prüfungen im Browser und Lasttests (NBomber). Spec Component 13 sieht sie vor; sie sind offen.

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
2. `test`: alle Testprojekte außer den Integrationstests, mit Coverlet-Abdeckung, JUnit- und TRX-Berichten.
3. `pester`: Pester 5.6.1 über `src/windows/deploy/tests`.
4. `integration`: Integrationstests über den Docker-Socket von util02 (Ryuk aus, Aufräumen per `after_script`, Wiederholung höchstens 2-mal, Zeitlimit 30 Minuten).

Eine Pipeline für Merge Requests läuft nie aus Forks. Eine Mindestabdeckung ist nicht erzwungen; die Abdeckung wird nur ausgewiesen. Merge nur mit grüner Pipeline.
