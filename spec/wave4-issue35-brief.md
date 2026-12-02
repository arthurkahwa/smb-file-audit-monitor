---
name: wave4-issue35-brief
description: iPad Server/Freigaben, Ereignisprotokoll, ML-Insights (Swift Charts), Manipulationsalarm, Offline
---

# Issue #35: iPad: Server/Freigaben, Ereignisprotokoll, ML-Insights (Swift Charts), Manipulationsalarm, Offline

## Kontext

Solution: `src/windows/SmbFileAuditMonitor.sln`

### Was existiert

- **Issue #34** muss VOR #35 abgeschlossen sein (vollständiges iPad-Projekt + JWT-Login + SignalR-Live-Feed)
- **Kerberos Login Prototype** (`src/ios/ioskerberos/`): existiert als Referenz

### Was in #34 erstellt wird (Voraussetzung für #35)

- Vollständiges iPad-SWiFTUI-Projekt (`src/ios/fileaudit/`)
- JWT-Auth-Flow
- SignalR-Live-Feed-Integration

### Was #35 zusätzlich benötigt

1. **Server/Shares-Ansicht**:
   - `ServersView`: Liste aller Server mit Status (online/offline, Heartbeat)
   - `SharesView`: Freigaben pro Server mit Event-Anzahl und verdächtigen Events
   - `ServerHealthView`: Watcher-Heartbeat-Status, Datenbankschreib-Status, Spool-Größe
   - REST-Aufrufe: `GET /api/servers`, `GET /api/shares`

2. **Ereignisprotokoll-Ansicht**:
   - `EventLogView`: Vollständige Ereignisliste mit Filtern (Server, Freigabe, Aktion, Zeitraum)
   - Paginierung (`before`-Cursor, `pageSize`)
   - Sortierung: neueste zuerst
   - Tiefklick: vollständige Ereignisdetails (Pfad, Benutzer-Pseudonym, Aktion, Risiko, Score)

3. **ML-Insights mit Swift Charts**:
   - `MLInsightsView` mit Swift Charts:
     - **Balkendiagramm**: Events pro Aktion (Create→teal, Update→sky, Delete→red, Rename→amber)
     - **Tortendiagramm**: Risikostufen (Low→slate, Medium→amber, High/Critical→rot)
     - **Liniendiagramm**: Anomalie-Trend über Zeit (`/api/ml/trends`)
     - **Tabelle**: Top verdächtige Dateien
     - **Tabelle**: Top verdächtige Benutzer
   - Daten von WebApp-Endpunkten aus #33 (`/api/ml/summary`, `/api/ml/trends`)

4. **Manipulationsalarm**:
   - `TamperAlertView`: LEDGER-Integritäts Checks (`GET /api/ledger/verify`)
   - Verifikationsstatus anzeigen (OK/FEHLER/IN_BEARBEITUNG)
   - Bei Tamper-Befund: **Vollbild-Alarm** (rot, pulsierend) mit Details
   - Herzschlags-Check: `GET /api/health` → SQL-Readiness-Check

5. **Offline-Zustände**:
   - Network reachability (`NetworkFramework`)
   - Offline-Queue: Ereignisse, die gesehen wurden, aber nicht gespeichert sind (relevant für ML-Insights)
   - Offline-Banner im UI ("Keine Verbindung — Anzeige veralteter Daten")
   - Automatische Synchronisation bei Wiederherstellung der Verbindung
   -_cached_ Daten aus Keychain/Dateisystem für Offline-Anzeige

6. **Navigation**:
   - `TabView` mit Tabs: Live-Feed | Server | ML-Insights | Ereignisprotokoll | Sicherheit
   - `NavigationStack` für Detailansichten

## Spec-Constraints

- **Swift Charts** (Apple's `Charts` framework) — KEINE third-party chart libraries
- **Dark-first theme**: Farben müssen mit WebApp identisch sein (CSS-Variablen aus `theme.css` als Quelle für Color-Scheme)
  - Create→teal, Update→sky, Delete→red, Rename→amber
  - Low→slate, Medium→amber, High/Critical→red (Critical pulsierend)
- **Chart.js** (Web) und **Swift Charts** (iPad) nutzen dieselben Datenstrukturen
- **Ledger tamper-evidence**: `FileAuditEvents` append-only, Verdachtsfälle rot pulsierend anzeigen
- **GDPR**: Nur `SubjectId`, keine Klarnamen in iPad-App
- **iPadOS 17+**, SwiftUI uniquement

## Abhängigkeiten

- Issue #34 (JWT-Login, SignalR-Live-Feed) MÜSSEN abgeschlossen sein
- WebApp aus #33: ML-Dashboard-Endpunkte (`/api/ml/summary`, `/api/ml/trends`)
- WebApp bestehende Endpunkte: `/api/servers`, `/api/shares`, `/api/events`, `/api/ledger/*`

## Testanforderungen

- Unit-Tests für alle View-Modelle (`@main` `@Observable` or `@ObservableObject`)
- Mock der API- und SignalR-Verbindungen für Tests
- Offline-Szenarien testen (keine echte Hardware nötig, nur Simulator)
