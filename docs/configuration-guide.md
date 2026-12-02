# Konfigurationsleitfaden

Quellen der Werte: die mitgelieferten `appsettings.json`, Umgebungsvariablen (`Abschnitt__Schlüssel`), bei der Web-App zusätzlich `dotnet user-secrets` und für Geheimnisse der Secret-Store. Geheimnisse stehen nie in `appsettings*.json`.

Zusätzlich gibt es änderbare Einstellungen in der Tabelle `AppSettings` (Seite „Einstellungen“, `GET`/`PUT /api/settings`, Ändern nur `FileAuditAdmins`). Nur die Schlüssel aus dem `SettingsCatalog` sind änderbar (Abschnitt 4). Ein gespeicherter Wert hat Vorrang vor der Konfiguration; der Watcher liest sie per `usp_Watcher_GetSettings`, die Web-App lädt sie beim Start.

## 1. Watcher (`SmbFileAuditMonitor.WatcherService/appsettings.json`)

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `ConnectionStrings:FileAudit` | leer | Umgebungsspezifisch. SQL-Server und Datenbank; in Produktion Integrated Security, kein Passwort |
| `ServerIdentity:DisplayName` | leer (Maschinenname) | Anzeigename des Servers |
| `ServerIdentity:HeartbeatIntervalSeconds` | 30 | Heartbeat-Intervall |
| `CollectionEngine:CoalesceWindowMs` | 750 | Coalescing-Fenster (Office-Temp-Rename-Muster) |
| `CollectionEngine:CorrelationWindowMs` | 2000 | Korrelationsfenster |
| `CollectionEngine:CorrelationGraceMs` | 8000 | Nachlaufzeit der Korrelation |
| `CollectionEngine:MaxClockSkewMs` | 2000 | Maximale Uhrenabweichung |
| `CollectionEngine:SaclCheckIntervalMinutes` | 60 | SACL-Prüfintervall |
| `CollectionEngine:AutoRepairSacl` | false | SACL automatisch reparieren |
| `CollectionEngine:EnableBaselineScan` | true | Basis-Scan beim Start |
| `CollectionEngine:EnableDowntimeReconciliation` | true | Abgleich nach Ausfallzeit (`AttributionState = Reconciled`) |
| `CollectionEngine:EnableFileShareAuditing` | false | Nur auf markierten Servern |
| `CollectionEngine:WatchPermissionChanges` | true | Rechteänderungen erfassen |
| `EventLogScrubSettings:EnableAutoScrub` | true | Automatische Bereinigung |
| `EventLogScrubSettings:EnableClear` | false | Security-Log leeren; nur mit `ArchiveDirectory` (sonst Startfehler) |
| `EventLogScrubSettings:ArchiveDirectory` | leer | Archivverzeichnis für das Leeren |
| `EventLogScrubSettings:ScrubIntervalMinutes` | 10 | Intervall |
| `EventLogScrubSettings:ScrubBatchSize` | 500 | Stapelgröße (höchstens 1000) |
| `EventLogScrubSettings:RetainRecentMinutes` | 1440 (laut Katalog, nicht in der mitgelieferten Datei) | Sicherheitsabstand, mindestens 60 |
| `StoredSettings:RefreshIntervalSeconds` | 60 | Abfrageintervall der gespeicherten Einstellungen |
| `Telemetry:OtlpEndpoint` | leer | Optional, OTLP (gRPC) für Metriken und Traces |
| `WatcherSettings:MaintenanceIntervalSeconds` | 5 | Wartungstakt |
| `WatcherSettings:ShutdownDeadlineSeconds` | 25 | Frist zum Leeren von Kanal und Spool (der Host wartet 15 s länger) |
| `WatcherSettings:SpoolMaxSizeMb` | 2048 | Höchstgröße des Spools |
| `Paths:DataDirectory` | `C:\ProgramData\SmbFileAuditMonitor\Watcher` | Spool, Scrub-Journal, Identitätspuffer, `instance.id`; unter `%ProgramData%\SmbFileAuditMonitor` |
| `Paths:LogDirectory` | leer (`<DataDirectory>\logs`) | Umgebungsspezifisch |
| `Serilog:*` | Information, `Microsoft` Warning | Protokollstufen |

Das Installationsskript setzt Umgebungswerte als Registry-Wert `Environment` des Dienstes (`DOTNET_ENVIRONMENT`, `ConnectionStrings__FileAudit`, `ServerIdentity__DisplayName`, `Paths__*`). Weitere Parameter: `src/windows/SmbFileAuditMonitor.WatcherService/INSTALLATION.md`.

Geheimnisse des Watchers (DPAPI, `%ProgramData%\SmbFileAuditMonitor\secrets`): `Privacy.SubjectKeyHmac`, `Privacy.EventKeyHmac` (je mindestens 32 Byte, auf allen Watchern gleich), `Privacy.PendingIdentityKey` (genau 32 Byte, je Server), `Sql.Password` (nur bei SQL-Login im Lab).

## 2. Web-App (`SmbFileAuditMonitor.WebApp/appsettings.json`)

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `ConnectionStrings:FileAudit` | leer | Umgebungsspezifisch |
| `Auth:Negotiate:Enabled` | true (in `appsettings.Development.json` false) | Windows-Anmeldung im Browser; aus = Seiten offen, nur Workstation |
| `Auth:Ldap:Server` | leer | Umgebungsspezifisch, Domänenname; nur LDAPS |
| `Auth:Ldap:Port` | 636 | LDAPS-Port |
| `Auth:Ldap:BaseDn` | leer | Basis-DN |
| `Auth:Ldap:UpnSuffix` | leer | UPN-Suffix für die Anmeldung |
| `Auth:Ldap:GroupCacheMinutes` | 15 | Cache der Gruppenabfrage |
| `Auth:Ldap:BindUserSecret` / `BindPasswordSecret` | `LdapBindUser` / `LdapBindPassword` | Namen der Geheimnisse für den Lese-Bind |
| `Auth:Groups:Admins` / `Auditors` | `FileAuditAdmins` / `SecurityAuditors` | AD-Gruppen für die Rollen |
| `Auth:Jwt:Issuer` / `Audience` | `SmbFileAuditMonitor` / `SmbFileAuditMonitor.Api` | JWT-Angaben |
| `Auth:Jwt:LifetimeMinutes` | 480 | Gültigkeit eines Tokens |
| `Auth:Jwt:MaxSessionHours` | 12 | Höchstdauer einer Sitzung über Erneuerungen |
| `Auth:Jwt:SigningKeySecret` / `PreviousSigningKeySecret` | `JwtSigningKey` / `JwtSigningKey.Previous` | Geheimnisse; mindestens 32 Byte; der vorherige Schlüssel erlaubt einen Schlüsselwechsel |
| `Auth:Throttle:MaxFailures` / `WindowMinutes` | 5 / 15 | Sperre bei Fehlanmeldungen |
| `RateLimiting:Login:PermitLimit` / `WindowSeconds` | 10 / 60 | Limit für `POST /api/auth/login` je Client-IP |
| `RateLimiting:Api:PermitLimit` / `WindowSeconds` | 600 / 60 | Allgemeines Limit (Health ausgenommen) |
| `EventFeed:PollIntervalMs` | 1000 | Live-Feed-Abfrage (100 bis 60000) |
| `EventFeed:BatchSize` | 200 | Stapelgröße (höchstens 1000) |
| `EventFeed:SettleMs` | 1000 | Beruhigungszeit (höchstens 30000) |
| `EventFeed:ReplayMax` | 500 | Nachlieferung nach Verbindungsabbruch (höchstens 2000) |
| `EventFeed:Enabled` | nicht gesetzt | Nullbar; abschaltbar |
| `LedgerSettings:VerificationIntervalHours` | 6 | Prüfintervall (1 bis 168) |
| `LedgerSettings:DigestIntervalMinutes` | 30 | Digest-Intervall (1 bis 1440) |
| `LedgerSettings:StartupVerificationDelaySeconds` | 60 | Verzögerung der ersten Prüfung |
| `LedgerSettings:DigestStorageTarget` | leer | Umgebungsspezifisch: Verzeichnis der Digest-Ablage |
| `LedgerSettings:AlertOnVerificationFailure` | true | Alarm bei fehlgeschlagener Prüfung (Hub-Meldung) |
| `LedgerSettings:Enabled` | nicht gesetzt | Nullbar; abschaltbar |
| `MlSettings:AnomalyScoreThreshold` | 0.75 | Schwellwert für „anomal“ |
| `Privacy:Retention:Enabled` | true | Täglicher Aufbewahrungslauf |
| `Privacy:Retention:RetentionDays` | 1095 | Aufbewahrung der Betroffenendaten (3 Jahre) |
| `Privacy:Retention:StartDelay` / `Interval` | 00:05:00 / 1.00:00:00 | Startverzögerung und Intervall |
| `Servers:HeartbeatIntervalSeconds` | 30 | Erwartetes Heartbeat-Intervall; offline ab dem Doppelten |
| `Secrets:Directory` | nicht gesetzt | Unter Windows: Verzeichnis des DPAPI-Secret-Stores; sonst liest die Web-App `Secrets:<Name>` aus der Konfiguration (user-secrets, Umgebungsvariablen) |
| `Telemetry:OtlpEndpoint` | leer | Optional; `/metrics` (Prometheus) ist immer aktiv |
| `AllowedHosts` | `*` | |

`WatcherSettings:WebAppNotifyUrl` erscheint in der Umgebungsansicht der Einstellungsseite, wird aber von keinem Code ausgewertet.

Geheimnisse der Web-App: `JwtSigningKey` (mindestens 32 Byte), optional `JwtSigningKey.Previous`, `LdapBindUser`, `LdapBindPassword`. Auf dem Mac z. B. `dotnet user-secrets set "Secrets:JwtSigningKey" "<Wert>" --project src/windows/SmbFileAuditMonitor.WebApp`.

Rollen: Die Richtlinie `AdminOnly` verlangt die Rolle `FileAuditAdmins`; `Auditor` lässt `FileAuditAdmins` und `SecurityAuditors` zu. Die Mitgliedschaft wird in AD gepflegt (`Auth:Groups:*` ordnet die AD-Gruppennamen den Rollen zu).

## 3. ML (`MlSettings`, Klasse `SmbFileAuditMonitor.ML.MlSettings`)

`AnomalyScoreThreshold` 0,75; `RiskModelPath` `models/risk_classifier.zip`; `AnomalyModelPath` `models/anomaly_detector.zip`; `UserProfileModelPath` `models/user_profiles.zip`; `RetrainingScheduleCron` `0 4 * * 0`; `MinTrainingEvents` 10000; `SensitiveExtensions` (`.pst .bak .sql .key .pfx .kdbx .pem .p12`); `SensitiveDirectoryKeywords` (`confidential hr payroll legal executive finance`); `EnableRealTimeScoring` true. Von der Web-App ausgewertet wird nur `MlSettings:AnomalyScoreThreshold`; siehe `docs/ml-guide.md`.

## 4. Änderbare Einstellungen (Einstellungsseite)

Wertebereiche (Min bis Max, Standard):

- `CollectionEngine:CoalesceWindowMs` 100–10000 (750); `CorrelationWindowMs` 500–30000 (2000); `CorrelationGraceMs` 1000–120000 (8000); `MaxClockSkewMs` 0–60000 (2000); `SaclCheckIntervalMinutes` 5–1440 (60); `EnableBaselineScan`, `EnableDowntimeReconciliation`, `WatchPermissionChanges` (je true)
- `EventLogScrubSettings:EnableAutoScrub` (true); `ScrubIntervalMinutes` 1–1440 (10); `RetainRecentMinutes` 60–1440 (1440)
- `LedgerSettings:VerificationIntervalHours` 1–168 (6); `DigestIntervalMinutes` 5–1440 (30)
- `MlSettings:AnomalyScoreThreshold` 0–1 (0.75)
- `EventFeed:PollIntervalMs` 250–60000 (1000); `BatchSize` 10–1000 (200); `ReplayMax` 0–5000 (500)

Die fünf umgebungsspezifischen Schlüssel (`Auth:Ldap:Server`, `ConnectionStrings:FileAudit` nur Server und Datenbank, `WatcherSettings:WebAppNotifyUrl`, `LedgerSettings:DigestStorageTarget`, `Paths:LogDirectory`) zeigt die Seite nur lesend; Geheimnisse sind nie änderbar.

## 5. iPad-App

Die App liest keine Konfigurationsdatei. Die Anmeldemaske fragt Benutzer, Kennwort, Realm (Vorgabe `LAB.LOCAL`) und optional den KDC-Host ab; Details in `docs/ipad-app-guide.md`.
