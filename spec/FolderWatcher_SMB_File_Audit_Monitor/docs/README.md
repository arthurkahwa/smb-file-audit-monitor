# SmbFileAuditMonitor

## Übersicht

On-Prem-Audit-Monitor für SMB-Dateifreigaben der a+p Architekten. Erfasst jede Dateioperation mit Active-Directory-Benutzer, speichert sie in einer SQL-Server-2022-Ledger-Datenbank und stellt sie durch eine Web-App (ASP.NET Core + SignalR) und eine iPad-App (SwiftUI) bereit.

## Schnellstart

```bash
# Solution auf macOS bauen
dotnet build src/windows/SmbFileAuditMonitor.sln -warnaserror

# Integrationstests (erfordert Docker-Host util02)
source src/tools/util02-docker.sh
dotnet test

# Web-App lokal starten
ASPNETCORE_ENVIRONMENT=LocalDev dotnet run --project src/SmbFileAuditMonitor.WebApp
```

## Architektur (ASCII)

```
  Dateioperationen
       │
       ▼
  ┌─────────────────────────────────────────┐
  │  File Server 1 ─┐                       │
  │  File Server 2 ─┤  Watcher Services     │
  │  File Server N ─┘  (Event Log Reader)   │
  └────────────┬────┘                       │
               │ SQL (append-only)           │
               ▼                             │
  ┌─────────────────────────────────────────┐│
  │  SQL Server 2022 — FileAuditDb          ││
  │  ┌───────────────────┐                  ││
  │  │ FileAuditEvents   │ (Ledger, append) ││
  │  │ DataSubjects      │ (3y retention)   ││
  │  │ FileAuditEventScores ┘(ML scores)    ││
  │  │ MonitoredServers  ─┐                 ││
  │  │ MonitoredShares    │                ││
  │  └───────────────────┘                ││
  └────────────────┬──────────────────────┘│
                   │ REST + SignalR         │
                   ▼                        │
  ┌────────────────────────────────────────┐│
  │  Web-App (IIS) ──────────────────────┐ │
  │  Razor Pages + API + SignalR Hub     │ │
  └──────────────────────────────────────┘ │
                   │ SignalR                │
                   ▼                        │
  ┌────────────────────────────────────────┐│
  │  Browser (Chrome/Firefox)              │
  └────────────────────────────────────────┘
  ┌────────────────────────────────────────┐
  │  iPad (SwiftUI) — JWT over LDAP        │
  └────────────────────────────────────────┘
```

## Komponenten

| Komponente | Projekt | Issue |
|---|---|---|
| Korrelations-Engine | `SmbFileAuditMonitor.Shared` | #3b |
| ML-Bibliothek | `SmbFileAuditMonitor.ML` | #32 |
| Watcher-Dienste | `SmbFileAuditMonitor.WatcherService` | #42, #22 |
| Web-App (API + Razor) | `SmbFileAuditMonitor.WebApp` | #33, #34 |
| iPad-App | `ios/SmbFileAuditMonitor/` | #35 |
| SQL-Init-Skript | `src/sql/init-database.sql` | — |

## Tests

```bash
dotnet test                                                    # gesamte Suite
dotnet test --filter "FullyQualifiedName~Shared"               # Shared-Tests
dotnet test --filter "FullyQualifiedName~Integration"          # Integration (Testcontainers)
```

## Environment

| | Development (`lab.local`) | Production (`ap-architekten.local`) |
|---|---|---|
| AD | `lab.local` | `ap-architekten.local` |
| SQL Host | Docker-Container auf util02 | Native Windows Server 2022 |
| DB | `FileAuditDb` | `FileAuditDb` |
| Auth | SQL-Login | Integrated Security |
| ASPNETCORE_ENVIRONMENT | `Development` | `Production` |

## Links

- [Deployment Guide](deployment-guide.md)
- [Security Guide](security-guide.md)
- [Privacy Guide (GDPR/DSGVO)](privacy-guide.md)
- [Operations Guide](operations-guide.md)
- [Testing Guide](testing-guide.md)
- [Design System](design-system.md)
- [Configuration Guide](configuration-guide.md)
- [Spec](../spec/SMB_FILE_AUDIT_MONITOR_SPEC.md)
- [Decisions](DECISIONS.md)
- [Open Gaps](OPEN_GAPS.md)
