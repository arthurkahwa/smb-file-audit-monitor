# Bereitstellungsleitfaden

Stand 2026-12-03: Die Installation läuft unbeaufsichtigt über `src/windows/deploy/install-all.ps1` mit einem Bereitstellungsmanifest als einziger Eingabe (Anleitung und Voraussetzungen: `src/windows/deploy/README.md`). In `lab.local` ist sie unter Produktionsbedingungen erprobt (frische Installation, zweiter Lauf ohne Änderung, Deinstallation und Neuinstallation, Rauchtest und Neustarttest). Für Produktion wird dasselbe Kit mit `deployment.prod.psd1` verwendet; nur die Manifestwerte unterscheiden sich. Die Abschnitte unten beschreiben, was der Installer tut und was im Betrieb zu prüfen ist.

## 1. NTFS-Überwachung (je Dateiserver)

Der Watcher korreliert `FileSystemWatcher`-Ereignisse mit den Security-Log-Ereignissen 4663, 4660, 4656 und 4670. Dafür muss auf jedem Dateiserver die Überwachung des Dateisystems aktiv sein und die überwachten Freigabeordner müssen eine passende SACL haben (Schreiben, Löschen, Berechtigungen ändern, Besitz übernehmen).

- Der Watcher prüft die SACL periodisch (`CollectionEngine:SaclCheckIntervalMinutes`, Standard 60) und protokolliert das Ergebnis in `AuditConfigCheckRecords`. `CollectionEngine:AutoRepairSacl` ist standardmäßig `false`.
- Auf Domänencontrollern setzt die „Default Domain Controllers Policy“ die Benutzerrechte; siehe Schritt 5.
- Ordner-Anlagen werden über ListDirectory am neuen Ordner zugeordnet (`Matched`); dafür muss die Freigaben-SACL den Eintrag „Jeder, Erfolg, ListDirectory, nur Ordner (CI)“ enthalten (`src/windows/deploy/set-share-sacl.ps1`, Issue #57). Ungepaarte Lese-Ereignisse auf Ordnern verwirft der Watcher.

## 2. Datenbank

Voraussetzung: SQL Server 2022 mit AD-Anmeldung; das ausführende Administratorkonto ist sysadmin über seine Windows-Anmeldung. `src/windows/sql/init-database.sql` ist die Quelle der Wahrheit für das Schema und läuft auf Linux (Lab) und Windows (Produktion).

1. Der Installer führt auf dem Web-Host `init-database.sql` und alle Migrationen `src/windows/sql/migrations/001` bis `012` in Namensreihenfolge aus (jedes Skript idempotent, eine Verbindung je Skript wie bei `sqlcmd -I`).
2. Er legt die Windows-Logins der gMSAs an: Web-App-gMSA in `role_webapp`, je Dateiserver das Watcher-gMSA in `role_watcher`. SQL-Logins und Passwörter gibt es nicht.
3. Prüfen: `FileAuditEvents` ist Ledger-Tabelle (`SELECT name, ledger_type_desc FROM sys.tables WHERE name = 'FileAuditEvents'` zeigt `APPEND_ONLY_LEDGER_TABLE`).
4. Rollen: `role_watcher` schreibt nur über Prozeduren (`usp_Watcher_*`); `role_webapp` liest und darf UPDATE/DELETE auf `FileAuditEvents` nicht. Verwendet wird nie `sa`.
5. TDE: in `init-database.sql` als auskommentierter Schritt 1 vorbereitet. Aktivieren nur bewusst, und das Zertifikat sichern.
6. SQL Server Audit: Das Skript legt `FileAuditDb_Audit` und `FileAuditDb_AuditSpec` an. Prüfen: `SELECT name, status_desc FROM sys.dm_server_audit_status`. Der Audit-Pfad darf nicht die Digest-Ablage sein.

## 3. Digest-Ablage (WORM-Ziel)

Automatischer Digest-Upload gibt es nur für Azure Storage; on-prem erzeugt die Web-App die Digests selbst (`sys.sp_generate_database_ledger_digest`, Standard alle 30 Minuten, `LedgerSettings:DigestIntervalMinutes`) und schreibt sie über `FileDigestStore` in das Verzeichnis `LedgerSettings:DigestStorageTarget`. Dateien werden nur neu angelegt (`FileMode.CreateNew`), nie überschrieben oder gelöscht; das Verzeichnis wird nicht angelegt, ein fehlendes Ziel ist ein Konfigurationsfehler.

- Zielverzeichnis als Freigabe oder Pfad anlegen und dem Konto der Web-App nur Schreib- und Leserechte ohne Löschen geben. Das Write-once-Verhalten muss das Ziel selbst liefern; das Verzeichnis erzwingt es nicht.
- Prüfen, dass tatsächlich Dateien entstehen: Verzeichnis nach einem Intervall ansehen, `GET /api/ledger/status` und die Seite „Sicherheit“ ansehen. Ein stillschweigend fehlschlagendes Ziel hebt die Manipulationserkennung auf.
- Unabhängigkeit: Im vorgesehenen Betrieb verwalten dieselben zwei Administratoren Datenbankhost und Digest-Ablage; die Ablage ist damit nicht unabhängig von den Datenbank-Administratoren (`init-database.sql`, Schritt 6, Spec Component 10.11). Siehe `docs/security-guide.md`.

## 4. SQL Server Audit bestätigen

Siehe Schritt 2 Nr. 7. Zusätzlich im Betrieb: Dateien im Audit-Verzeichnis wachsen, und das Verzeichnis ist auf Linux ein gemountetes Volume (sonst gehen die Daten mit `docker rm` verloren).

## 5. Watcher auf jedem Dateiserver

`install-all.ps1` auf dem Dateiserver: Überwachungsrichtlinie (Dateisystem, Handleänderung, optional Dateifreigabe; über GUIDs, sprachunabhängig), Security-Log mindestens 1 GB, SACL der Freigaben aus `FileServers[].Shares`, Server-Zeile und Freigaben in der Datenbank (gebunden an das eigene Watcher-gMSA), danach `install-service.ps1` mit dem gMSA und Integrated Security.

- Dienstkonto: eigenes gMSA je Dateiserver (`FileServers[].WatcherGmsa`). Der Installer vergibt „Event Log Readers“, `SeSecurityPrivilege` und `SeServiceLogonRight`; auf Domänencontrollern ergänzt er Rechte, die die Default Domain Controllers Policy festlegt, dort.
- Geheimnisse (DPAPI): `Privacy.SubjectKeyHmac` und `Privacy.EventKeyHmac` erzeugt der Installer beim ersten Watcher der Umgebung; weitere Dateiserver brauchen dieselben Schlüssel (Übernahme noch nicht automatisiert, #77). `Privacy.PendingIdentityKey` ist je Server verschieden.
- Prüfen: Rauchprüfung des Installers (Dienst läuft, Heartbeat mit gebundenem Login), danach `smoke-test.ps1` als normaler Domänenbenutzer und `verify-smoke-test.ps1`.

## 6. Web-App (IIS)

`install-all.ps1` auf dem Web-Host: IIS-Rollen, HTTPS-Zertifikat (vorhanden oder von der Unternehmens-CA, nie selbstsigniert), Programmdateien (self-contained), `web.config` mit den Umgebungswerten (`ConnectionStrings__FileAudit` mit Integrated Security, `Auth__Ldap__*` aus dem AD, `WatcherSettings__WebAppNotifyUrl` = öffentliche Adresse, daraus leitet die Web-App die zulässigen Hosts ab, `LedgerSettings__DigestStorageTarget`, `Secrets__Directory`, `Telemetry__AllowAnonymousMetrics=false`), Secret-Store mit `JwtSigningKey` (DPAPI) unter `%ProgramData%\SmbFileAuditMonitor-WebApp\secrets`, App-Pool unter dem gMSA (immer laufend, Benutzerprofil geladen), Site mit SNI-Bindung `https://<HostName>`, Windows-Authentifizierung (Kerberos, SPN `HTTP/<HostName>` am gMSA, `useAppPoolCredentials`), Firewall-Regel und Write-once-Rechte des gMSA auf der Digest-Ablage, wenn sie auf demselben Host liegt.

- LDAP-Abfragen bindet die Web-App ohne Bind-Geheimnisse als App-Pool-gMSA (Negotiate über LDAPS).
- Lokal auf dem Mac: `ASPNETCORE_ENVIRONMENT=Development dotnet run --project src/windows/SmbFileAuditMonitor.WebApp`.

## 7. AD-Gruppen

Die Rollen kommen aus AD-Gruppen, Standardnamen ohne Domänenpräfix: `FileAuditAdmins` (Administration, Richtlinie `AdminOnly`) und `SecurityAuditors` (Lesezugriff, Richtlinie `Auditor`). Die Namen sind über `Auth:Groups:Admins` und `Auth:Groups:Auditors` änderbar. Die Gruppen müssen im Verzeichnis angelegt und mit den berechtigten Personen befüllt werden. Der Lese-Bind der Web-App für Gruppenabfragen nutzt die Geheimnisse `LdapBindUser` und `LdapBindPassword`.

## 8. Scrubber-Rechte

Der Scrubber des Security-Logs braucht „Manage auditing and security log“ je Server (setzt der Installer). Windows kann keine Einzeleinträge löschen; das Leeren (`EventLogScrubSettings:EnableClear`, Standard `false`) ist Opt-in, braucht ein `ArchiveDirectory` und läuft nur, wenn alle Einträge bestätigt im Ledger stehen (Details: DECISIONS.md, Event-Log-Scrubber).

## 9. Ledger-Prüfung

Die Web-App prüft das Ledger nach `LedgerSettings:StartupVerificationDelaySeconds` (60) und dann alle `VerificationIntervalHours` (6). Auf Anforderung: `POST /api/ledger/verify` (nur `FileAuditAdmins`) bzw. Schaltfläche auf der Sicherheitsseite. Ergebnisse stehen in `LedgerVerificationRecords` und `GET /api/ledger/history`. Vorgehen bei einem Alarm: `docs/security-guide.md`.

## 10. ML-Modelle

Siehe `docs/ml-guide.md`; ein Trainingsjob ist in der Web-App derzeit nicht verdrahtet.
