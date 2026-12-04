# Betriebsleitfaden

Nicht im Repository umgesetzt und deshalb hier nur als offene Punkte vermerkt: Hochverfügbarkeit (SQL Availability Group, SignalR-Redis-Backplane), automatisierte Partitions-, Index- und Statistikpflege, Sicherungs- und Wiederherstellungsprozesse, SIEM-Anbindung, Alarmregeln. Die Abschnitte 4 und 5 beschreiben deshalb nur, was bekannt ist, und geben keine Zielwerte vor.

## 1. Health und Metriken

Web-App (ohne Anmeldung, nicht rate-limitiert):

- `GET /health/live`: Prozess läuft, keine Abhängigkeiten.
- `GET /health/ready`: zusätzlich SQL erreichbar (Verbindungstest mit 5 s Zeitlimit); Fehlerdetails stehen nicht in der Antwort.
- `GET /metrics`: Prometheus-Format, ohne Identitäten; nur mit Bearer-Token einer Auditor-/Admin-Rolle (`Telemetry:AllowAnonymousMetrics`, Standard `false`). Optional zusätzlich OTLP über `Telemetry:OtlpEndpoint`.

Der Watcher hat keinen HTTP-Endpunkt; Metriken gehen per OTLP an `Telemetry:OtlpEndpoint` (z. B. an einen Collector). Der Meter heißt `SmbFileAuditMonitor`; vorhandene Messgrößen:

| Name | Bedeutung |
|---|---|
| `smbaudit.events.captured` | gespoolte Ereignisse je Aktion und Zuordnungszustand |
| `smbaudit.fs.raw_events` / `smbaudit.fs.logical_events` | `FileSystemWatcher`-Ereignisse vor/nach Coalescing |
| `smbaudit.correlation.events` | korrelierte Ereignisse je Zuordnungszustand |
| `smbaudit.correlation.directory_timestamp_dropped` | verworfene Verzeichnis-Zeitstempel |
| `smbaudit.pipeline.channel.depth` | Füllstand des Erfassungskanals |
| `smbaudit.spool.depth` | Einträge im Spool |
| `smbaudit.sql.write.duration` / `smbaudit.sql.batch.size` | Dauer und Größe der Ledger-Schreibvorgänge |
| `smbaudit.deadletter.events` | Dead-Letter geschrieben, erneut eingespielt, verworfen |
| `smbaudit.deadletter.pending` | Bestand offener Dead-Letter (Status `Pending`) laut Datenbank, nur Web-App, einmal je Minute aktualisiert |
| `smbaudit.ledger.verifications` | Ledger-Prüfungen je Ergebnis |
| `smbaudit.scrub.events` | Scrubber-Ereignisse |
| `smbaudit.reconciliation.discrepancies` | per Abgleich rekonstruierte Ereignisse |

Traces (Quelle `SmbFileAuditMonitor`, Export per OTLP): `correlation.drain` und `ledger.insert` im Watcher, `eventfeed.publish` (Versand an SignalR, Tag `event.count`) und die ASP.NET-Core-Anfragen in der Web-App. Fehlerantworten tragen die `traceId` im `ProblemDetails`.

Alarmschwellen sind nicht festgelegt. Sinnvolle Kandidaten sind ein dauerhaft wachsender `spool.depth`, jedes Ergebnis `TamperDetected`, ein Server ohne aktuellen Heartbeat (offline ab dem Doppelten von `Servers:HeartbeatIntervalSeconds`) und ein wachsender Dead-Letter-Bestand.

Server-Status: Seite „Server“ bzw. `GET /api/servers`, Freigaben `GET /api/shares`.

## 2. Abläufe

**Dead-Letter** (Ereignisse, die nicht ins Ledger gelangten): `GET /api/ops/dead-letters` (Seite „Betrieb“) listet sie. Erneut einspielen: `POST /api/ops/dead-letters/{id}/replay`; die Prozedur `usp_Admin_ReplayDeadLetter` ist idempotent (`AlreadyReplayed`, `AlreadyInLedger`, `Unresolved`, `Invalid`) und protokolliert im `AppAuditLog`. Verwerfen mit Begründung: `POST /api/ops/dead-letters/{id}/discard`. Beide Aktionen nur `FileAuditAdmins`.

**Abgleich und Abdeckung**: `GET /api/ops/reconciliation` zeigt die Abgleichläufe je Server und die Freigabenabdeckung. Der Abgleich nach einer Ausfallzeit läuft beim Start (`CollectionEngine:EnableDowntimeReconciliation`); nachgetragene Ereignisse tragen `AttributionState = Reconciled`.

**SACL- und Überwachungsfehler**: Ergebnisse der Prüfung stehen in `AuditConfigCheckRecords` (Intervall `SaclCheckIntervalMinutes`). Bei Fehlern die SACL der Freigabe bzw. die Überwachungsrichtlinie am Server korrigieren. `AutoRepairSacl` ist standardmäßig aus.

**Uhrenabweichung**: Die Korrelation toleriert `CollectionEngine:MaxClockSkewMs` (2000). Bei Abweichung zwischen Dateiserver und Datenbank die Zeitsynchronisierung (Domänenzeit) prüfen.

**Security-Log**: Der Scrubber ist standardmäßig nur berichtend; Leeren nur mit `EnableClear` und `ArchiveDirectory` (`docs/deployment-guide.md`). Nach einem Lauf mit Ergebnis `DataAtRisk` (Alarm, `EventLogScrubRecords`) liegt die Restdatei im Archivverzeichnis; die Nachverarbeitung ist manuell.

**Dienst**: `Get-Service SmbFileAuditMonitor`; Neustart bei Fehler nach 5 s (Installer). Beim Beenden leert der Dienst Kanal und Spool innerhalb von `ShutdownDeadlineSeconds` (25); überschreitet der Dienststeuerungs-Manager die Frist, bleiben die Daten im Spool und gehen beim nächsten Start weiter.

## 3. Einstellungen im Betrieb

Änderbare Parameter (Seite „Einstellungen“): `docs/configuration-guide.md`, Abschnitt 4. Änderungen am Watcher werden vom Watcher im Intervall `StoredSettings:RefreshIntervalSeconds` übernommen.

## 4. Kapazität

Das Ledger ist monatlich partitioniert (`pf_FileAuditEvents_Monthly`, Erweiterung über Migration `011-partition-extension.sql`). Die Zeilen sind klein, aber zahlreich; der Platzbedarf hängt von der Anzahl Dateioperationen ab und ist anhand realer Zahlen zu bestimmen. Der Spool des Watchers ist auf `SpoolMaxSizeMb` (2048) begrenzt.

## 5. Sicherung und Wiederherstellung

Es gibt keine Sicherungsskripte. Anforderungen: Datenbank samt Ledger sichern; nach jeder Wiederherstellung die Ledger-Prüfung gegen die aufbewahrten Digests ausführen (`docs/security-guide.md`, Abschnitt 3 und 7); TDE-Zertifikat getrennt sichern, falls TDE aktiv ist; Digest-Ablage und SQL-Audit-Dateien in die Sicherung einbeziehen. Für RTO und RPO gibt es keine Vorgaben im Repository.
