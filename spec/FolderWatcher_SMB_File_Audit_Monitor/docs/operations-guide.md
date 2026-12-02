# Operations Guide — SmbFileAuditMonitor

## 1. Health-Endpoints und Metriken

### Health-Checks

| Endpoint | Beschreibung |
|---|---|
| `/health/live` |Alive-Check (Anwendungsprozess läuft) |
| `/health/ready` | Ready-Check (Datenbank erreichbar, alle Dienste verfügbar) |

### Metriken-Katalog

| Metrik | Typ | Beschreibung |
|---|---|---|
| `smbaudit.events.captured` | Counter | Anzahl erfaselter Dateioperationen |
| `smbaudit.events.correlated` | Counter | Anzahl erfolgreich korrelierter Events |
| `smbaudit.events.scrubbed` | Counter | Anzahl bereinigter Event-Log-Einträge |
| `smbaudit.deadletter.count` | Counter | Anzahl Totenschlangen-Ereisse |
| `smbaudit.reconciliation.scan_duration` | Histogram | Dauer von Reconciliation-Scans |
| `dotnet_http_requests_duration_seconds` | Histogram | HTTP-Anfrage-Dauer (OpenTelemetry) |
| `dotnet_exceptions_total` | Counter | .NET-Ausnahmen |

Prometheus-Endpunkt: `GET /metrics`

## 2. Runbooks

### 2.1 Dead-Letter Replay

```
POST /api/deadletters/{id}/replay  — Einzelne Nachricht wiederholen
POST /api/deadletters/replay-all   — Alle wiederholen
POST /api/deadletters/{id}/discard  — Einzelne verwerfen
```

**Vorgehen:**
1. `GET /api/deadletters` — Liste prüfen
2. `POST /api/deadletters/{id}/replay` — erfolgreiche Antwort bedeutet, die Nachricht wurde zurück in die Pipeline eingespeist
3. Eventuell manuelle Analyse der `RawPayloadJson` (pseudonymisiert — kein Benutzername)

### 2.2 Reconciliation

```
POST /api/reconciliation/scan — Scan auslösen
GET  /api/reconciliation/scans — Scan-Verlauf
```

**Vorgehen:**
1. Startzeit prüfen (Startet sofort, dauert je nach Dateimenge)
2. Auf Status "Completed" warten
3. `DiscrepanciesFound` prüfen — wenn > 0: fehlende Events durch Reconciliation synthetisiert

### 2.3 SACL-/Audit-Konfigurationsfehler

- Prüfen: `GET /api/config/checks`
- `AuditPolicyOk`: "Audit object access" aktiv?
- `SaclPresent`: Freigabe-Root und Unterordner haben SACLs?
- `Reachable`: Freigabe erreichbar?

### 2.4 Clock-Skew-Warnungen

Wenn Watcher und SQL-Server unterschiedliche Uhrzeiten haben (> 5 Minuten Differenz), kann die Korrelation fehlschlagen. NTP auf allen Servern konfigurieren:

```bash
# Linux (Container)
ntpdate util01.lab.local

# Windows (Dateiserver)
w32tm /config /syncfromflags:DOMAIN /update
net stop w32time && net start w32time
```

## 3. HA-Operationen (SQL Availability Group, SignalR Redis Backplane)

### 3.1 SQL Availability Group Failover

1. Primary-Instance wechseln (`ALTER AVAILABILITY GROUP ... SET PRIMARY`)
2. Connection String anpassen (Server-Name gleicht sich automatisch über Always On)
3. Watcher-Spool leert sich automatisch (Retry-Logik)
4. RTO: ca. 5 Minuten (Failover + Spool-Drain)
5. RPO: 0 (durable Spool garantiert keine Datenverluste)

### 3.2 SignalR Redis Backplane (bei horizontaler Skalierung)

- Redis-Instanz konfigurieren: `appsettings.Production.json` → `SignalR:RedisConnectionString`
- Jeder Web-Instance-Instanz die Redis-Verbindung mitteilen

### 3.3 Rolling Deploys

1. Alte Instanz auf `Disabled` setzen (HTTP 503)
2. Auf `drain` warten (aktuelle Verbindungen beenden)
3. Neue Version deployen
4. Auf `Online` setzen
5. **Nie mehrere Instanzen gleichzeitig entfernen**

## 4. Capacity & Storage Sizing

### FileAuditEvents (append-only Ledger)

- **Monatliche Events pro Server**: ca. 50.000 (bei 100 Events/Sekunde sustained)
- **Speicher pro Event**: ca. 500 Bytes (FilePath + Action + Metadata + Hashes)
- **Monatlicher Speicher pro Server**: 25 MB
- **Jahresspeicher**: 300 MB (vor Ledger-Overhead)

### FileAuditEventScores (reguläre Tabelle)

- **Monatlicher Speicher**: 5 MB
- **Jährliche Bereinigung**: `usp_PurgeOldScores` nach 90 Tagen

### Wartung

- **Partitionierung**: Monatliche Partitionen für `FileAuditEvents` (ab ca. 500 GB)
- **Index-Pflege**: Monatlich `ALTER INDEX ... REBUILD`
- **Statistiken**: Wöchentlich `UPDATE STATISTICS`
