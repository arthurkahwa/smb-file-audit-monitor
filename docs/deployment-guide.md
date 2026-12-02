# Bereitstellungsleitfaden

Stand: nur die Schritte 1, 2 und 5 sind gegen `lab.local` erprobt (Watcher auf `util01`, Datenbank als Container auf `util02`). Die IIS-Bereitstellung der Web-App (Schritt 6) ist in `src/windows/deploy/` noch nicht umgesetzt; die Installer unter `spec/FolderWatcher_SMB_File_Audit_Monitor/deploy/` sind Spec-Entwürfe und nie gegen einen echten Windows-Host gelaufen. Für `ap-architekten.local` liegt keine verifizierte Bereitstellung vor.

## 1. NTFS-Überwachung (je Dateiserver)

Der Watcher korreliert `FileSystemWatcher`-Ereignisse mit den Security-Log-Ereignissen 4663, 4660, 4656 und 4670. Dafür muss auf jedem Dateiserver die Überwachung des Dateisystems aktiv sein und die überwachten Freigabeordner müssen eine passende SACL haben (Schreiben, Löschen, Berechtigungen ändern, Besitz übernehmen).

- Der Watcher prüft die SACL periodisch (`CollectionEngine:SaclCheckIntervalMinutes`, Standard 60) und protokolliert das Ergebnis in `AuditConfigCheckRecords`. `CollectionEngine:AutoRepairSacl` ist standardmäßig `false`.
- Auf Domänencontrollern setzt die „Default Domain Controllers Policy“ die Benutzerrechte; siehe Schritt 5.
- Ordner-Anlagen erzeugen wegen der Lese-Öffnung kein Security-Log-Ereignis und erscheinen als `Inferred` oder `NoSubject` (Issue #57).

## 2. Datenbank

Voraussetzung: SQL Server 2022. `src/windows/sql/init-database.sql` ist die Quelle der Wahrheit für das Schema (nicht EF-Migrationen) und läuft auf Linux (Dev) und Windows (Prod); die Plattform wird aus `sys.dm_os_host_info` gelesen.

1. `init-database.sql` mit `sqlcmd -I` ausführen (`QUOTED_IDENTIFIER ON` ist für Ledger-Tabellen Pflicht).
2. Migrationen für bestehende Datenbanken in Reihenfolge anwenden: `src/windows/sql/migrations/001` bis `011`. Die Skripte sind idempotent. (Die Lab-Anleitung unter `deploy/README.md` nennt `002`–`010`; `011-partition-extension.sql` existiert zusätzlich.)
3. Prüfen: `FileAuditEvents` ist Ledger-Tabelle (`SELECT name, ledger_type_desc FROM sys.tables WHERE name = 'FileAuditEvents'` zeigt `APPEND_ONLY_LEDGER_TABLE`).
4. Rollen: `role_watcher` darf nur über Prozeduren (`usp_Watcher_*`) schreiben und hat auf `FileAuditEvents` SELECT, INSERT, UPDATE und DELETE per DENY gesperrt. `role_webapp` liest und darf UPDATE/DELETE auf `FileAuditEvents` nicht. Verwendet wird nie `sa`.
5. Lab-Logins: `src/windows/sql/create-dev-logins.sql` legt `sfam_dev` und `sfam_webapp` an (beide in `role_webapp`); die Passwörter kommen als sqlcmd-Variablen `DEV_PW` und `WEBAPP_PW`. Der Watcher-Login entsteht mit `src/windows/deploy/sql/lab-prepare-watcher.sql` (siehe `src/windows/deploy/README.md`, Schritt 3).
6. TDE: in `init-database.sql` als auskommentierter Schritt 1 vorbereitet (Master-Key, Zertifikat, Datenbankverschlüsselungsschlüssel). Aktivieren nur bewusst, und das Zertifikat sichern.
7. SQL Server Audit: Das Skript legt `FileAuditDb_Audit` (Datei-Ziel, `/var/opt/mssql/audit/` auf Linux, `C:\SQLAudit\` auf Windows) und `FileAuditDb_AuditSpec` an. Prüfen: `SELECT name, status_desc FROM sys.dm_server_audit_status` und `sys.database_audit_specifications`. Der Audit-Pfad darf nicht die Digest-Ablage sein (Audit-Einträge nennen Betroffene).

## 3. Digest-Ablage (WORM-Ziel)

Automatischer Digest-Upload gibt es nur für Azure Storage; on-prem erzeugt die Web-App die Digests selbst (`sys.sp_generate_database_ledger_digest`, Standard alle 30 Minuten, `LedgerSettings:DigestIntervalMinutes`) und schreibt sie über `FileDigestStore` in das Verzeichnis `LedgerSettings:DigestStorageTarget`. Dateien werden nur neu angelegt (`FileMode.CreateNew`), nie überschrieben oder gelöscht; das Verzeichnis wird nicht angelegt, ein fehlendes Ziel ist ein Konfigurationsfehler.

- Zielverzeichnis als Freigabe oder Pfad anlegen und dem Konto der Web-App nur Schreib- und Leserechte ohne Löschen geben. Das Write-once-Verhalten muss das Ziel selbst liefern; das Verzeichnis erzwingt es nicht.
- Prüfen, dass tatsächlich Dateien entstehen: Verzeichnis nach einem Intervall ansehen, `GET /api/ledger/status` und die Seite „Sicherheit“ ansehen. Ein stillschweigend fehlschlagendes Ziel hebt die Manipulationserkennung auf.
- Unabhängigkeit: Im vorgesehenen Betrieb verwalten dieselben zwei Administratoren Datenbankhost und Digest-Ablage; die Ablage ist damit nicht unabhängig von den Datenbank-Administratoren (`init-database.sql`, Schritt 6, Spec Component 10.11). Siehe `docs/security-guide.md`.

## 4. SQL Server Audit bestätigen

Siehe Schritt 2 Nr. 7. Zusätzlich im Betrieb: Dateien im Audit-Verzeichnis wachsen, und das Verzeichnis ist auf Linux ein gemountetes Volume (sonst gehen die Daten mit `docker rm` verloren).

## 5. Watcher auf jedem Dateiserver

Detailanleitung mit Befehlen: `src/windows/deploy/README.md` (Lab-Testkit) und `src/windows/SmbFileAuditMonitor.WatcherService/INSTALLATION.md` (Parameter des Installers).

1. Einmal veröffentlichen (self-contained, damit keine Runtime nötig ist):
   `dotnet publish src/windows/SmbFileAuditMonitor.WatcherService -c Release -r win-x64 --self-contained true -o out/testkit/watcher`
2. Installer und Manifest auf den Server kopieren; als Administrator in Windows PowerShell 5.1 `lab.manifest.psd1` aus `lab.manifest.example.psd1` erstellen und `.\install-lab.ps1 -WhatIf -Verbose`, danach `.\install-lab.ps1 -Verbose` ausführen. Alternativ direkt `install-service.ps1` (Parameter: `-PublishPath`, `-Environment`, `-ServiceAccount`, `-SubjectKeyHmac`, `-EventKeyHmac`, `-StartService`, `-Uninstall`, `-PurgeData`, `-ReplaceSecrets`, `-WhatIf`).
3. Dienstkonto: LocalSystem, gMSA oder Dienstbenutzer; virtuelle Konten, LocalService und NetworkService werden abgelehnt. Der Installer vergibt „Event Log Readers“ (nur dieses Konto), `SeSecurityPrivilege` („Manage auditing and security log“) und `SeServiceLogonRight` und legt das Datenverzeichnis `%ProgramData%\SmbFileAuditMonitor` mit restriktiver ACL an. Leserechte auf die überwachten Freigaben und die SQL-Rolle `role_watcher` bzw. der Login des Watchers müssen vorhanden sein.
4. Geheimnisse (DPAPI): `Privacy.SubjectKeyHmac` und `Privacy.EventKeyHmac` müssen auf allen Watchern gleich sein (mindestens 32 Byte), `Privacy.PendingIdentityKey` ist je Server verschieden (32 Byte). Im Lab erzeugt `install-lab.ps1` mit `GenerateHmacKeys = $true` Schlüssel nur für diesen Server; bei mehreren Servern deshalb `$false` setzen und dieselben Schlüssel abfragen.
5. Je Server `ServerIdentity:DisplayName` eindeutig setzen (Installer-Parameter `-DisplayName`, im Dienst die Umgebungsvariable `ServerIdentity__DisplayName`). Die `InstanceId` entsteht beim ersten Start (`instance.id` im Datenverzeichnis).
6. Prüfen: `Get-Service SmbFileAuditMonitor`, Protokolle unter `C:\ProgramData\SmbFileAuditMonitor\Watcher\logs`, Zeile in `MonitoredServers` mit aktuellem `LastHeartbeatOn` und `DbPrincipal`, danach der Rauchtest (`smoke-test.ps1`, `verify-smoke-test.ps1`).
7. Auf Domänencontrollern setzt der Installer Gruppenmitgliedschaften über ADSI und warnt, wenn die „Default Domain Controllers Policy“ die Benutzerrechte ohne das Dienstkonto festlegt; dann das Konto dort ergänzen und `gpupdate /force` ausführen.

Deinstallation: `.\install-service.ps1 -Uninstall` (Daten bleiben) bzw. mit `-PurgeData`.

## 6. Web-App (IIS)

Entscheidung (DECISIONS.md): IIS mit ASP.NET Core Module, Windows-Authentifizierung (Negotiate) und JWT als Doppelschema, SQL-Rolle `role_webapp`. Ein Installationsskript dafür ist in `src/windows/deploy/` nicht vorhanden; die Spec-Entwürfe `install-webapp.ps1` und `install-all.ps1` sind ungetestet. Ohne diese Skripte sind folgende Punkte von Hand zu erledigen:

- Veröffentlichen: `dotnet publish src/windows/SmbFileAuditMonitor.WebApp -c Release`.
- Konfiguration: `ConnectionStrings:FileAudit`, `Auth:Ldap:*`, `LedgerSettings:DigestStorageTarget`, Geheimnisse und `Secrets:Directory` (siehe `docs/configuration-guide.md`).
- Lokal auf dem Mac: `ASPNETCORE_ENVIRONMENT=Development dotnet run --project src/windows/SmbFileAuditMonitor.WebApp`; `appsettings.Development.json` schaltet `Auth:Negotiate:Enabled` aus, die Seiten sind dann offen (nur Workstation).

## 7. AD-Gruppen

Die Rollen kommen aus AD-Gruppen, Standardnamen ohne Domänenpräfix: `FileAuditAdmins` (Administration, Richtlinie `AdminOnly`) und `SecurityAuditors` (Lesezugriff, Richtlinie `Auditor`). Die Namen sind über `Auth:Groups:Admins` und `Auth:Groups:Auditors` änderbar. Die Gruppen müssen im Verzeichnis angelegt und mit den berechtigten Personen befüllt werden. Der Lese-Bind der Web-App für Gruppenabfragen nutzt die Geheimnisse `LdapBindUser` und `LdapBindPassword`.

## 8. Scrubber-Rechte

Der Scrubber des Security-Logs braucht „Manage auditing and security log“ je Server (setzt der Installer). Windows kann keine Einzeleinträge löschen; das Leeren (`EventLogScrubSettings:EnableClear`, Standard `false`) ist Opt-in, braucht ein `ArchiveDirectory` und läuft nur, wenn alle Einträge bestätigt im Ledger stehen (Details: DECISIONS.md, Event-Log-Scrubber).

## 9. Ledger-Prüfung

Die Web-App prüft das Ledger nach `LedgerSettings:StartupVerificationDelaySeconds` (60) und dann alle `VerificationIntervalHours` (6). Auf Anforderung: `POST /api/ledger/verify` (nur `FileAuditAdmins`) bzw. Schaltfläche auf der Sicherheitsseite. Ergebnisse stehen in `LedgerVerificationRecords` und `GET /api/ledger/history`. Vorgehen bei einem Alarm: `docs/security-guide.md`.

## 10. ML-Modelle

Siehe `docs/ml-guide.md`; ein Trainingsjob ist in der Web-App derzeit nicht verdrahtet.
