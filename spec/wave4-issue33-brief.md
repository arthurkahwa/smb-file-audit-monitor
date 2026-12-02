---
name: wave4-issue33-brief
description: Dashboard und ML-Insights (Chart.js) — REST-API + Index.cshtml aktualisieren
---

# Issue #33: Dashboard und ML-Insights (Chart.js)

## Kontext

Solution: `src/windows/SmbFileAuditMonitor.sln`
WebApp: `src/windows/SmbFileAuditMonitor.WebApp/`

### Was existiert

- **ML Library** (`SmbFileAuditMonitor.ML`): `AnomalyDetector`, `RiskClassifier`, `UserProfiler`, `ModelTrainer`
- **EventDto** (`WebApp/Events/EventModels.cs`): enthält bereits `RiskLevel`, `AnomalyScore`, `IsSuspicious`
- **Events API** (`WebApp/Events/EventsEndpoints.cs`): `GET /api/events`, `/api/events/lookups`, `/api/events/display`
- **SignalR Hub** (`WebApp/Events/AuditHub.cs`): `ReceiveAuditEvent`, Gap-Replay
- **MlSettings** (`SmbFileAuditMonitor.ML/MlSettings.cs`): `AnomalyScoreThreshold`, `EnableRealTimeScoring`
- **MlOptions** (`WebApp/Events/MlOptions.cs`): liest `MlSettings` aus Konfiguration
- **Index.cshtml** (`WebApp/Pages/Index.cshtml`): **Platzhalter** mit statischen Beispieldaten ("Echte Daten, Live-Feed und APIs folgen mit #21")
- **FileAuditEventScore** (`Shared/Models/FileAuditEventScore.cs`): Datenbank-Modell mit `AnomalyScore`, `RiskLevel`, `IsSuspicious`, `ScoredOn`, `ModelVersion`
- **Program.cs**: alle Endpunkte registriert, keine ML-Endpunkte

### Was fehlt

1. **REST-Endpunkte** für ML-Dashboard-Insights:
   - `GET /api/ml/summary` — aggregated stats: `todayCount`, `suspiciousCount`, `highRiskCount`, `serversOnline`, `byAction: {Create,Update,Delete,Rename} {count}`, `byRisk: {Low,Medium,High,Critical} {count}`, `byServer: [{id, name, eventCount, suspiciousCount}]`
   - `GET /api/ml/trends?hours=24` — Zeitreihendaten für Chart.js: `[{hour, total, suspicious, highRisk}]`
   - `GET /api/ml/top-risky?limit=10` — Top gefährdete Dateien: `[{filePath, subjectId, score, riskLevel}]`
   - `GET /api/ml/top-users?limit=10` — Top nutzer nach verdächtigen Events: `[{subjectId, name, count, avgScore}]`

2. **Integration in Index.cshtml**: Statische Daten durch Live-Feed + REST-Aufrufe ersetzen
   - Stat-Zahlen live abrufen (`/api/ml/summary`)
   - Chart.js Balkendiagramm für Aktion-Aufteilung (farbe gemäß theme.css: Create→teal, Update→sky, Delete→red, Rename→amber)
   - Chart.js Tortendiagramm für Risikostufen (Low→slate, Medium→High→red, Critical→rot+pulsierend)
   - Live-Ereignisse über SignalR-Hub (`ReceiveAuditEvent`) in den Tisch einfügen
   - Datenzeilen mit `riskLevel`-Klasse (`row lvl-Low` bis `lvl-Critical`)
   - `no-store`-Headers für alle API-Aufrufe

3. **ML-Endpunkte-Datei erstellen**: `src/windows/SmbFileAuditMonitor.WebApp/Ml/MlEndpoints.cs` (Verzeichnis `Ml/`)
   - Extension-Methode `MapMlDashboardEndpoints()`
   - DTOs in separater Datei `Ml/MlDtos.cs`

4. **Program.cs aktualisieren**: `app.MapMlDashboardEndpoints()` nach `app.MapSettingsEndpoints()`

5. **Tests**: `SmbFileAuditMonitor.WebApp.Tests/Ml/MlDashboardTests.cs`

## Spec-Constraints

- **Dark-first theme** (Component 4b): CSS-Variablen aus `theme.css` nutzen, keine harten Farben
- **Chart.js** von cdnjs laden, Farben aus Theme-Tokens lesen
- **Keine Klaridentität** in API-Antworten — nur `SubjectId`, niemals Benutzername
- Score-Schwellwert aus `MlOptions.AnomalyScoreThreshold` lesen, nicht hart kodieren
- `no-store` für alle API-Antworten

## Abhängigkeiten

- `IEventLogQuery` für Events-Zugriff (bereits vorhanden)
- `FileAuditReadDbContext` für Aggregationsabfragen (bereits vorhanden)
- `MlSettings` für Schwellwerte (bereits vorhanden)
