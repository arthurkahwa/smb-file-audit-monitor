# Testing Guide — SmbFileAuditMonitor

## 1. Testmatrix

| Projekt | Typ | Framework | Target |
|---|---|---|---|
| `SmbFileAuditMonitor.Shared.Tests` | Unit | xunit | net10.0 |
| `SmbFileAuditMonitor.WebApp.Tests` | Unit | xunit + WebApplicationFactory | net10.0 |
| `SmbFileAuditMonitor.IntegrationTests` | Integration | xunit + Testcontainers | net10.0 |
| `SmbFileAuditMonitor.ML.Tests` | Unit | xunit | net10.0 |
| `SmbFileAuditMonitor.WatcherService.Tests` | Unit | xunit | net10.0 |
| `SmbFileAuditMonitor.LoadTests` | Load | NBomber | net10.0 |
| `SmbFileAuditMonitor.E2ETests` | E2E + a11y | Playwright + axe | net10.0 |

## 2. Lokales Ausführen

```bash
# Gesamte Suite (Unit + Integration)
dotnet test src/SmbFileAuditMonitor.sln

# Nur Unit-Tests (schnell, keine Docker-Abhängigkeit)
dotnet test src/windows/SmbFileAuditMonitor.sln --filter "FullyQualifiedName!~Integration"

# Nur Integrationstests (erfordert Docker-Host util02)
source src/tools/util02-docker.sh
dotnet test src/windows/SmbFileAuditMonitor.sln --filter "FullyQualifiedName~Integration"

# Einzelne Testklasse
dotnet test src/tests/SmbFileAuditMonitor.Shared.Tests --filter "FullyQualifiedName~CorrelatorTests"

# Einzelner Test
dotnet test --filter "FullyQualifiedName~SmokeTest.IndexPage_Should_Load"
```

## 3. Testcontainers SQL Server 2022

Integrationstests starten einen SQL Server 2022 Container (Linux, amd64) über den Docker-Socket von util02.

```bash
# Voraussetzungen
source src/tools/util02-docker.sh

# Erwartetes Verhalten:
# — Container „Test_MSSQL_2022" startet
# — init-database.sql wird ausgeführt
# — Ledger-Test: INSERT → OK, UPDATE/DELETE → SQL-Fehler
# — Idempotenz-Test: Batch-Insert dupliziert nichts
# — Spool-Recovery-Test: Kill zwischen Flush, Restart → kein Datenverlust
# — GDPR-Test: Keine Rohbenutzernamen in Logs, Crypto-Shred funktioniert
# — Auth-Test: Out-of-Scope-Users erhalten 403
```

## 4. GDPR-Compliance-Tests

Explizite Tests, die sicherstellen, dass keine personenbezogenen Daten in Logs, Spool oder Dead-Letter-Payloads erscheinen:

| Test | Beschreibung |
|---|---|
| `RawPayloadJson_kontainiert_kein_Klartext` | Dead-Letter-Payload enthält nur `SubjectId`, keinen `UserName` |
| `Logger_write_klartext_geht_nach_außen` | Serilog-Enricher pseudonymisieren Benutzernamen vor dem Schreiben |
| `CryptoShred_nullisiert_DataSubject` | Nach 3 Jahren: `UserName`, `Sid`, `DisplayName` sind NULL |
| `DSAR_Export_generiert_korrektes_PDF` | `POST /api/privacy/access/{subjectKey}` exportiert alle Events + DataSubject-Daten |
| `Audit_Log_ protokolliert jede Identitätsauflösung` | Jeder `DataSubject`-Lookup wird in `AppAuditLog` geschrieben |

## 5. Accessibility (axe/WCAG 2.1 AA)

Jede Razor Page wird mit axe-core auf WCAG 2.1 AA verletzungen geprüft:

```bash
# playwright test --project=chromium src/tests/SmbFileAuditMonitor.E2ETests/AccessibilityTest.cs
```

Prüft auf:
- Kontrastverhältnis ≥ 4.5:1 für Normaltext
- ARIA-Labels für interaktive Elemente
- Tab-Reihenfolge logisch
- Keine „skip-to-content"-Links vermisst
- Formulare haben Label-Elemente

## 6. Load/Soak-Tests

```bash
# 5 Minuten Lasttest: 50 gleichzeitige Users auf /api/events
dotnet run --project src/tests/SmbFileAuditMonitor.LoadTests

# 1 Stunde Soak-Test (stabile Verbindungen prüfen)
# config: holdFor: 1h in Program.cs
```

**Bestehen:** p95 < 500 ms, 0 % Fehlerquote.

## 7. CI-Gate und Coverage

Die CI-Pipeline (`.gitlab-ci.yml`) führt nacheinander aus:
1. **Build** (`dotnet build -warnaserror`) — 0 Warnungen, 0 Fehler
2. **Unit-Tests** (`dotnet test --filter '!~Integration'`) — alle grün
3. **Integrationstests** (Testcontainers auf util02) — alle grün

Das Coverage-Floor auf der Collection-Engine (Component 13.2) muss ≥ 80 % liegen.
