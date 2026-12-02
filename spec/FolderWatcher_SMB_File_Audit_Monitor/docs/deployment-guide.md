# Deployment Guide — SmbFileAuditMonitor

## 1. NTFS-Auditrichtlinie konfigurieren

Auf **jedem** Dateiserver:

1. Group Policy Editor öffnen (`gpmc.msc`)
2. Computerkonfiguration → Richtlinien → Windows-Einstellungen → Sicherheitseinstellungen → Objektzugriffsrichtlinie bearbeiten
3. "Objektzugriffsüberwachung aktivieren" aktivieren
4. Freigabe-Eigenschaften → Sicherheit → Erweitert → Überwachung: gewünschte Dateien/Freigaben hinzufügen
5. GPO aktualisieren: `gpupdate /force`

## 2. SQL Server 2022 einrichten

```bash
# Auf dem SQL-Host (Linux-Container oder Windows)
sqlcmd -S util02.lab.local,1433 -U sa -P <passwort> -i src/sql/init-database.sql
```

Prüfen:
- `LEDGER = ON` an der Datenbank
- `FileAuditEvents` existiert als append-only Ledger-Tabelle
- Rollen `role_watcher` und `role_webapp` existieren

## 3. Ledger-Digest-Speicherung einrichten

Das On-Prem-WORM-Ziel konfigurieren (z. B. `\\WORM01\LedgerDigests`).

**Component 10.11**: In dieser Bereitstellung ist die custody **nicht unabhängig** — dieselben Administratoren verwalten sowohl Datenbank-Host als auch WORM-Ziel. Das mechanische WORM-Eigentum (einmal schreiben, nie ändern) gilt, doch die Trennung der Verantwortung fehlt. Dies ist dokumentiert und bewusst akzeptiert.

Ein geplante Dienst im WebApp-Host ruft `sys.sp_generate_database_ledger_digest` im 30-Minuten-Takt ab und schreibt das JSON an das WORM-Ziel.

## 4. SQL Server Audit einrichten

Das init-database.sql konfiguriert automatisch:
- Server-Audit (Ziel: Datei auf separatem Volumen)
- Database Audit Specification (alle SELECT/INSERT/UPDATE/DELETE/ALTER auf dem Audit-Schema)

Prüfen:
```sql
SELECT * FROM sys.server_audits;
SELECT * FROM sys.database_audit_specifications;
```

## 5. Watcher-Dienste installieren

Auf jedem Dateiserver:

```powershell
# PowerShell als Administrator
.\install-service.ps1 -ManifestPath .\deployment.manifest.psd1
```

Jeder Watcher:
- Generiert auf dem ersten Lauf eine `InstanceId` (GUID)
- Registriert sich automatisch in `MonitoredServers`
- Zeigt sich in der WebApp als Server-Karte

Service-Konto braucht:
- Leserecht auf den überwerten Freigaben
- "Security Event Log lesen" (Event Log Readers)
- "Überwachung und Sicherheitsprotokoll verwalten" (für Scrubbing)
- SQL `role_watcher`

## 6. WebApp auf IIS部署

1. IIS mit ASP.NET Core Hosting Bundle installieren
2. Application Pool: Integration, No Managed Code
3. HTTPS-Zertifikat (AD CS "WebServer"-Vorlage)
4. App Pool-Konto: SQL `role_webapp`

## 7. AD-Gruppen

```powershell
# Active Directory
New-ADGroup -Name "FileAuditAdmins" -GroupScope Global
New-ADGroup -Name "SecurityAuditors" -GroupScope Global
```

## 8. Event-Log-Scrubber-Berechtigungen

"Überwachung und Sicherheitsprotokoll verwalten" pro Server.

## 9. Ledger-Verifikationsoperationen

- Geplante Verifikation: alle 6 Stunden (Standard)
- Manuelles Auslösen: `POST /api/ledger/verify`
- Bei Fehlschlag (Manipulation): höchster Alarm, SignalR-Benachrichtigung an alle Admins
