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
| `MlSettings:AnomalyScoreThreshold` | 0.75 | Schwellwert für „verdächtig“ (High/Critical) |
| `MlSettings:ModelDirectory` | leer | Umgebungsunabhängig; leer = `%ProgramData%\SmbFileAuditMonitor\WebApp\ml-models` (Windows). Muss unter `%ProgramData%` liegen; die Web-App legt es mit geschützter ACL selbst an |
| `MlSettings:EnableRealTimeScoring` | true | Bewertungsdienst der Web-App an/aus |
| `MlSettings:ExcludedPathSegments` | leer | Pfadsegmente (ganze Segmente, ohne Groß-/Kleinschreibung), deren Verkehr nicht bewertet und nicht trainiert wird (Test-/Generatorordner, z. B. `["_smoke","_lasttest"]`); in der Produktion leer lassen, siehe `docs/ml-guide.md` 3.2 |
| `Privacy:Retention:Enabled` | true | Täglicher Aufbewahrungslauf |
| `Privacy:Retention:RetentionDays` | 1095 | Aufbewahrung der Betroffenendaten (3 Jahre) |
| `Privacy:Retention:StartDelay` / `Interval` | 00:05:00 / 1.00:00:00 | Startverzögerung und Intervall |
| `Servers:HeartbeatIntervalSeconds` | 30 | Erwartetes Heartbeat-Intervall; offline ab dem Doppelten |
| `Secrets:Directory` | nicht gesetzt | Unter Windows: Verzeichnis des DPAPI-Secret-Stores; sonst liest die Web-App `Secrets:<Name>` aus der Konfiguration (user-secrets, Umgebungsvariablen) |
| `Telemetry:OtlpEndpoint` | leer | Optional; `/metrics` (Prometheus) ist immer aktiv |
| `Telemetry:AllowAnonymousMetrics` | false | In allen Umgebungen gleich (nicht umgebungsspezifisch): `/metrics` nur mit Bearer-Token einer Auditor-/Admin-Rolle. `true` nur, wenn der Port ausschließlich im Verwaltungsnetz erreichbar ist |
| `WatcherSettings:WebAppNotifyUrl` | leer | Umgebungsspezifisch: Adresse, unter der die Web-App erreichbar ist (z. B. `https://<webhost>/`). Daraus leitet die Web-App die erlaubten Host-Header ab |
| `AllowedHosts` | nicht gesetzt | Nicht setzen. Ohne Wert erlaubt die Web-App `localhost`, `127.0.0.1`, `[::1]` sowie Host und Kurzname aus `WatcherSettings:WebAppNotifyUrl`; andere Host-Header ergeben 400. Ein gesetzter Wert (Liste mit `;`) ersetzt die Ableitung vollständig |

`WatcherSettings:WebAppNotifyUrl` erscheint in der Umgebungsansicht der Einstellungsseite; die Web-App leitet daraus den Host-Filter ab (Entscheidung 2026-12-02, siehe Abschnitt 6). Fehlt der Schlüssel, ist die Web-App nur über `localhost` erreichbar; das Installationsskript muss ihn daher für die Web-App setzen (z. B. Umgebungsvariable `WatcherSettings__WebAppNotifyUrl` im IIS-Anwendungspool).

Geheimnisse der Web-App: `JwtSigningKey` (mindestens 32 Byte), optional `JwtSigningKey.Previous`, `LdapBindUser`, `LdapBindPassword`. Auf dem Mac z. B. `dotnet user-secrets set "Secrets:JwtSigningKey" "<Wert>" --project src/windows/SmbFileAuditMonitor.WebApp`.

Rollen: Die Richtlinie `AdminOnly` verlangt die Rolle `FileAuditAdmins`; `Auditor` lässt `FileAuditAdmins` und `SecurityAuditors` zu. Die Mitgliedschaft wird in AD gepflegt (`Auth:Groups:*` ordnet die AD-Gruppennamen den Rollen zu).

## 3. ML (`MlSettings`, Klasse `SmbFileAuditMonitor.ML.MlSettings`)

Ausgewertet vom Bewertungsdienst der Web-App (Issue #70). Begründung der Werte und Arbeitsweise: `docs/ml-guide.md`.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `AnomalyScoreThreshold` | 0.75 | Ab diesem Score verdächtig (High, ab 0,9 Critical); auch über die Einstellungsseite änderbar |
| `EnableRealTimeScoring` | true | Bewertungsdienst an/aus |
| `ModelDirectory` | leer | Modellablage; leer = `%ProgramData%\SmbFileAuditMonitor\WebApp\ml-models` (Windows), sonst `App_Data/ml-models`; relativ = ab Inhaltsverzeichnis |
| `RetrainingScheduleCron` | `0 4 * * 0` | Neutraining (5-Feld-Cron, Ortszeit `TimeZoneId`), Standard sonntags 04:00 |
| `MinTrainingEvents` | 10000 | Darunter bleibt die Regel-Basislinie aktiv (Kaltstart, täglicher neuer Versuch) |
| `TrainingWindowDays` / `MaxTrainingEvents` | 28 / 200000 | Trainingsfenster bzw. Obergrenze (jüngste zuerst) |
| `ScoringIntervalSeconds` / `ScoringBatchSize` | 30 / 500 | Takt und Stapelgröße der Bewertung |
| `BackfillDays` | 30 | Ältere unbewertete Ereignisse werden nicht nachbewertet |
| `BurstWindowMinutes` | 10 | Gleitendes Fenster für Serien je Pseudonym |
| `MassDeleteThreshold` | 50 | Löschungen im Fenster für Score 0,95 |
| `BulkActivityThreshold` | 300 | Ereignisse im Fenster für Massenaktivität (außerhalb der Geschäftszeit ein Drittel) |
| `BusinessHoursStart` / `BusinessHoursEnd` | 7 / 19 | Geschäftszeit (Ortszeit, Mo–Fr) |
| `TimeZoneId` | `W. Europe Standard Time` | Zeitzone für Geschäftszeit und Zeitplan |
| `SensitiveExtensions` | `.pst .bak .sql .key .pfx .kdbx .pem .p12` | Sensible Dateitypen |
| `SensitiveDirectoryKeywords` | `confidential hr payroll legal executive finance` | Sensible Verzeichnisse (Pfadsegmente) |

Die früheren Schlüssel `RiskModelPath`, `AnomalyModelPath` und `UserProfileModelPath` entfallen; Modelle liegen versioniert unter `ModelDirectory`.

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

## 6. Umgebungsparität (Entscheidung 2026-12-02)

Zwischen `lab.local` und Produktion unterscheiden sich nur die fünf Schlüssel aus Spec 0.3 (Abschnitt 4). Alles andere ist in `appsettings.json` festgelegt und gilt unverändert in beiden Umgebungen.
Der Host-Filter der Web-App braucht deshalb keinen eigenen Schlüssel: Er folgt aus `WatcherSettings:WebAppNotifyUrl`, der ohnehin auf die Web-App zeigt. `AllowedHosts` steht in keiner Konfigurationsdatei und wird nicht gesetzt.
`Telemetry:AllowAnonymousMetrics` ist kein Umgebungsschlüssel; der Wert `false` gilt in Lab und Produktion gleich.
Die JWT-Sperrliste liegt in `dbo.JwtRevocations` der Ledger-Datenbank (Migration `012-jwt-revocations.sql`) und übersteht damit Neustarts der Web-App, ohne zusätzlichen Konfigurationsschlüssel.
