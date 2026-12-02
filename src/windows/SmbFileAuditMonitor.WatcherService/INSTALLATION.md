# Watcher-Dienst – Installationsparameter

Der Dienst `SmbFileAuditMonitor` läuft je Dateiserver (das Security-Log ist lokal). Die Installation übernimmt
`src/windows/deploy/install-service.ps1` (siehe Abschnitt „Installer“); hier stehen die Parameter, die er setzt.

## Veröffentlichung

```powershell
dotnet publish src/windows/SmbFileAuditMonitor.WatcherService -c Release -r win-x64 --self-contained false -o <PublishPath>
```

Ausführbare Datei: `SmbFileAuditMonitor.WatcherService.exe` (Generic Host mit `AddWindowsService`, Dienstname
`SmbFileAuditMonitor`). Unter macOS/Linux beendet sich das Programm sofort mit Exitcode 2.

## Konfiguration (`appsettings.json`, keine Geheimnisse)

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `ConnectionStrings:FileAudit` | leer | **Umgebungsspezifisch.** SQL-Server und Datenbank, Integrated Security; nie ein Passwort |
| `ServerIdentity:DisplayName` | leer (= Maschinenname) | Anzeigename des Servers |
| `ServerIdentity:HeartbeatIntervalSeconds` | 30 | Heartbeat-Intervall |
| `CollectionEngine:*` | Spec 3b | Coalescing, Korrelationsfenster, Uhrabweichung, SACL-Prüfintervall, Reconciliation, `EnableFileShareAuditing` (nur auf markierten Servern) |
| `EventLogScrubSettings:*` | aktiv, 10 min, Leeren aus | Scrubber; `EnableClear` nur mit `ArchiveDirectory` |
| `WatcherSettings:ShutdownDeadlineSeconds` | 25 | Frist zum Leeren von Channel und Spool; der Host wartet 15 s länger |
| `WatcherSettings:SpoolMaxSizeMb` | 2048 | Höchstgröße des Spools |
| `Paths:DataDirectory` | `C:\ProgramData\SmbFileAuditMonitor\Watcher` | Spool, Scrub-Journal, Identitätspuffer, Reconciliation, `instance.id`; absoluter Pfad unter `%ProgramData%` |
| `Telemetry:OtlpEndpoint` | leer (= kein Export) | **Umgebungsspezifisch, optional.** OTLP-Endpunkt (gRPC, z. B. `http://otel-collector:4317`) für Metriken des Meters `SmbFileAuditMonitor` und Traces (Spec Component 8.2/8.3). Der Dienst hat keinen HTTP-Endpunkt, daher Push per OTLP statt Prometheus-Scraping; ein Collector kann die Metriken für Prometheus bereitstellen |
| `Paths:LogDirectory` | leer (= `<DataDirectory>\logs`) | **Umgebungsspezifisch.** Protokolle (ohne Identitäten); absoluter Pfad unter `%ProgramData%` |

Umgebungsspezifische Werte (`lab.local` bzw. Produktion) kommen über `appsettings.<Umgebung>.json` oder
Umgebungsvariablen des Dienstes (`ConnectionStrings__FileAudit`, `DOTNET_ENVIRONMENT`). Domänen-, Host- und SID-Werte
stehen nie im Code.

## Geheimnisse (DPAPI-Secret-Store, `%ProgramData%\SmbFileAuditMonitor\secrets`)

Unter dem Dienstkonto anzulegen (DPAPI `CurrentUser`):

| Name | Inhalt |
|---|---|
| `Privacy.SubjectKeyHmac` | HMAC-Schlüssel des `SubjectKey`, ≥ 32 Byte, **auf allen Watchern gleich** |
| `Privacy.EventKeyHmac` | HMAC-Schlüssel des `EventKey`, ≥ 32 Byte, **auf allen Watchern gleich** |
| `Privacy.PendingIdentityKey` | AES-256-Schlüssel des lokalen Identitätspuffers, genau 32 Byte, je Server |
| `Sql.Password` | nur im Lab mit SQL-Login; in Produktion entfällt er (Integrated Security) |

Fehlt ein Schlüssel, startet der Dienst nicht und nennt den Namen des Geheimnisses.

## Voraussetzungen auf dem Server

- `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 1` (das App-Manifest erklärt `longPathAware`).
- Dienstkonto: Mitglied von „Event Log Readers“ (nur dieses Konto), Benutzerrecht „Manage auditing and security log“
  (Scrubber, SACL-Prüfung), Leserechte auf die überwachten Freigabewurzeln, SQL-Rolle des Watchers.
- Daten- und Protokollverzeichnis: werden mit restriktiver ACL angelegt (SYSTEM, Administratoren, Dienstkonto;
  Vererbung aus; Pfadkette ab `%ProgramData%` geprüft). Ein bestehendes, zu offenes Verzeichnis verhindert den Start.
- Dienst-Wiederherstellung: Neustart nach 5 s (`sc.exe failure … actions= restart/5000`).
- Stopp-Frist des Dienststeuerungs-Managers mindestens `ShutdownDeadlineSeconds + 15` s.

## Installer (`src/windows/deploy/install-service.ps1`)

Als Administrator auf dem Dateiserver (Windows PowerShell 5.1 oder PowerShell 7), idempotent, mit `-WhatIf`:

```powershell
$subject = Read-Host 'Privacy.SubjectKeyHmac (Base64)' -AsSecureString
$eventKey = Read-Host 'Privacy.EventKeyHmac (Base64)' -AsSecureString
.\install-service.ps1 -PublishPath C:\Deploy\watcher-publish -Environment <Umgebung> `
    -ServiceAccount '<DOMÄNE>\<gMSA>$' -SubjectKeyHmac $subject -EventKeyHmac $eventKey -StartService
.\install-service.ps1 -PublishPath C:\Deploy\watcher-publish -Environment <Umgebung> -ServiceAccount '<DOMÄNE>\<gMSA>$' -WhatIf
.\install-service.ps1 -Uninstall [-PurgeData]
```

- Setzt `LongPathsEnabled`, hebt `WaitToKillServiceTimeout` auf mindestens `ShutdownDeadlineSeconds + 15` s an (nie
  absenken), legt `%ProgramData%\SmbFileAuditMonitor` mit `secrets`, Daten- und Protokollverzeichnis mit restriktiver
  ACL an (zu offene ACLs werden korrigiert), gleicht die Programmdateien ab, legt den Dienst an bzw. gleicht ihn an
  (Autostart, `restart/5000` auch bei Fehler-Exitcode, Dienstkonto, Registry-Wert `Environment` mit
  `DOTNET_ENVIRONMENT` und optional `ConnectionStrings__FileAudit`, `ServerIdentity__DisplayName`, `Paths__*`).
- Dienstkonto (außer LocalSystem): „Event Log Readers“, `SeSecurityPrivilege`, `SeServiceLogonRight`.
- Domänencontroller (`Win32_ComputerSystem.DomainRole` 4 oder 5, #46): Ein DC hat keine lokale SAM; „Event Log
  Readers“ (`S-1-5-32-573`) ist dort eine domänenlokale Gruppe unter `CN=Builtin`, die `Get-LocalGroup`/
  `Add-LocalGroupMember` nicht finden. Der Installer löst den Gruppennamen per SID auf (sprachunabhängig, z. B.
  „Ereignisprotokollleser“) und setzt die Mitgliedschaft über ADSI (`WinNT://<Rechner>/<Gruppe>,group`), nach
  vorheriger Prüfung (idempotent). Die Mitgliedschaft wirkt **domänenweit auf allen DCs**; der Installer weist darauf
  hin. Mitgliedsserver nutzen weiterhin die lokale Gruppe.
- Benutzerrechte auf Domänencontrollern: `SeSecurityPrivilege` und `SeServiceLogonRight` werden dort von der GPO
  „Default Domain Controllers Policy“ festgelegt; eine lokale Vergabe per `secedit` wird beim nächsten
  Richtlinienabgleich überschrieben. Der Installer vergibt die Rechte lokal, liest danach die `GptTmpl.inf` dieser GPO
  (`\\<DC>\SYSVOL\<Domäne>\Policies\{6AC1786C-016F-11D2-945F-00C04fB984F9}\…`) und warnt je Recht, das die GPO ohne das
  Dienstkonto festlegt (bzw. bei `-Uninstall`: das die GPO noch mit dem Dienstkonto festlegt). Ist die GPO nicht
  lesbar, warnt er ebenfalls. Die Abschlussmeldung endet dann mit „ACHTUNG … GPO anpassen“ statt mit einem stillen
  Erfolg. Abhilfe: In der Gruppenrichtlinienverwaltung die „Default Domain Controllers Policy“ bearbeiten
  (Computerkonfiguration > Richtlinien > Windows-Einstellungen > Sicherheitseinstellungen > Lokale Richtlinien >
  Zuweisen von Benutzerrechten), das Dienstkonto bei „Verwalten von Überwachungs- und Sicherheitsprotokollen“ und
  „Anmelden als Dienst“ ergänzen, danach `gpupdate /force`. Andere auf die OU „Domain Controllers“ verknüpfte GPOs
  prüft der Installer nicht.
- Daten- und Protokollverzeichnis müssen unterhalb von `%ProgramData%\SmbFileAuditMonitor` liegen.
- Schutz vor Link-Umlenkung und vorab angelegten Verzeichnissen: Der Installer bricht vor jeder Änderung ab, wenn ein
  Verzeichnis der Kette ab `%ProgramData%` ein Reparse-Point (Symlink/Junction) ist, ein vorhandenes Verzeichnis nicht
  SYSTEM bzw. Administratoren gehört oder anderen als SYSTEM, Administratoren und dem Dienstkonto Schreib- oder
  Anlegerechte gibt (Maske fail-closed wie `SecretAccessMask`). Ein vorhandenes `%ProgramData%\SmbFileAuditMonitor` wird
  vor dem Schreiben von Geheimnissen vollständig durchsucht (ohne Links zu folgen): Reparse-Points, Dateien mit mehreren
  harten Links und Einträge fremder Besitzer führen zum Abbruch. ACLs werden nie über einen Link gesetzt.
- ACLs setzt der Installer nur über eine Handle-Kette (`SetSecurityInfo`, nie `Set-Acl`): Per Pfad wird nur die
  Laufwerkswurzel geöffnet, jede weitere Komponente einzeln relativ zum Eltern-Handle (`NtCreateFile` mit
  `RootDirectory`, `FILE_OPEN_REPARSE_POINT`, `FILE_DIRECTORY_FILE`); fehlende Verzeichnisse werden so direkt mit
  restriktiver DACL angelegt. `FILE_FLAG_OPEN_REPARSE_POINT` beim Öffnen per vollem Pfad schützt nur die letzte
  Komponente – ein in eine Zwischenkomponente untergeschobener Junction würde verfolgt (#45). Nach jedem Öffnen wird
  deshalb zusätzlich der Endpfad des Handles (`GetFinalPathNameByHandleW`, Präfix `\\?\` entfernt, ohne
  Groß-/Kleinschreibung) mit dem erwarteten Pfad verglichen. Jede Abweichung, jeder Reparse-Point, ein
  Nicht-Verzeichnis und ein fremder Besitzer des Ziels (auf dem Handle geprüft) brechen vor jeder ACL-Änderung bzw.
  jedem Löschen ab. Die Handles der Kette bleiben bis zum Schreiben offen, ohne `FILE_SHARE_DELETE`, sodass kein Glied
  währenddessen umbenannt oder ersetzt werden kann.
- Reihenfolge beim Einrichten: Ist eine Änderung nötig, sperrt der Installer zuerst alle Verzeichnisse ab
  `%ProgramData%\SmbFileAuditMonitor` von oben nach unten auf SYSTEM und Administratoren (auch bereits korrekte
  Vorfahren; fehlende werden dabei angelegt), prüft danach Kette und Inhalt erneut und gibt dem Dienstkonto seine
  Rechte erst nach Abschluss aller Verzeichnisse. Ohne nötige Änderung wird nichts gesperrt (idempotent).
- Löschen (`-PurgeData`, Programmdateien) folgt keinem Link: Ein Link wird nur selbst entfernt. Bei `-PurgeData` gilt:
  `%ProgramData%\SmbFileAuditMonitor` prüfen (Kette, Besitzer, fremde Schreibrechte) → sperren (nur SYSTEM und
  Administratoren, Vererbung aus, Besitzer Administratoren) → erneut prüfen → löschen. Beim Löschen wird jedes
  Unterverzeichnis ebenso erst auf seinen Besitzer (SYSTEM, Administratoren, Dienstkonto) geprüft und dann vor dem
  Aufzählen gesperrt. Ist der Dienst schon entfernt, nennt `-ServiceAccount` das bisherige Dienstkonto.
- Verbleibendes Zeitfenster: Die Laufwerkswurzel wird per Pfad geöffnet und wie `%ProgramData%` nur über den Endpfad
  bestätigt. Vor dem Sperren kann das Dienstkonto in Verzeichnissen, in denen es bereits Vollzugriff hat, Einträge
  austauschen; das Sperren prüft den Besitzer auf dem Handle, die erneute Prüfung danach erkennt untergeschobene Links
  und Inhalte. Gelöscht wird nach dem Sperren weiterhin per Pfad; dann sind alle Vorfahren unterhalb von
  `%ProgramData%` (bzw. `%ProgramFiles%`) nur noch SYSTEM und Administratoren zugänglich. Hält ein anderer Prozess ein
  Verzeichnis der Kette mit Löschzugriff offen, bricht der Installer mit einer Freigabeverletzung ab, ohne etwas zu
  ändern. Gegen Administratoren und SYSTEM schützt der Installer nicht.
- Unterstützte Dienstkonten: LocalSystem (Standard), gMSA, Dienstbenutzer mit Passwort (`-ServiceAccountPassword` als
  SecureString oder Abfrage). Virtuelle Konten, LocalService und NetworkService werden abgelehnt.
- `-Uninstall` entfernt Dienst, Programmdateien, Gruppenmitgliedschaft und Benutzerrechte; Spool, Protokolle und
  Geheimnisse bleiben erhalten, außer mit `-PurgeData`.

### Geheimnisse unter dem Dienstkonto (gewählter Mechanismus)

DPAPI `CurrentUser` bindet jeden Blob an das Konto, das ihn erzeugt; der Administrator kann ihn nicht für das
Dienstkonto erzeugen. Der Installer verwendet deshalb eine **einmalige geplante Aufgabe unter dem Dienstkonto**:

1. Je Geheimnis eine Staging-Datei `<name>.staging` im ACL-geschützten Secret-Verzeichnis (DPAPI `LocalMachine`,
   Entropie `SmbFileAuditMonitor.Staging:<name>`), nur für die Sekunden bis zum Import.
2. Eine geplante Aufgabe unter dem Dienstkonto (LocalSystem: `ServiceAccount`, gMSA: Anmeldetyp `Password` ohne
   Passwort, Dienstbenutzer: mit Passwort) führt ein Import-Skript ohne Geheimnisse aus. Es schützt jedes Geheimnis mit
   DPAPI `CurrentUser` im Format des `FileSecretStore` (Header `SFSB`, Version 1, Bereich `CurrentUser`; Entropie
   `SmbFileAuditMonitor.Secret:<name>`; Datei `<name>.secret`, atomar ersetzt) und löscht die Staging-Dateien.
3. Der Installer entfernt Aufgabe, Import-Skript und übrig gebliebene Staging-Dateien in jedem Fall. gMSA und
   Dienstbenutzer erhalten dafür vorübergehend „Als Batchauftrag anmelden“ (`SeBatchLogonRight`), das danach wieder
   entzogen wird, sofern der Installer es vergeben hat.

Verworfen: ein Helfermodus des Dienstes (zusätzliche Schnittstelle, über die der Dienst Geheimnisse annimmt) und
`Start-Process -Credential` (funktioniert nicht in Remote-Sitzungen von `install-all.ps1`).

Geheimnisse nimmt der Installer nur als SecureString an (Parameter, Pipeline-Objekt mit gleichnamigen Eigenschaften
oder Abfrage); sie erscheinen nie in Ausgabe, Transkript, Protokoll oder Dateien außerhalb des Secret-Stores.
HMAC-Schlüssel werden als Base64 übergeben (mindestens 32 Byte) und nur mit `-ReplaceSecrets` ersetzt;
`Privacy.PendingIdentityKey` erzeugt der Installer je Server zufällig (32 Byte) und ersetzt ihn nur bei einem Wechsel
des Dienstkontos (dann ist `-ReplaceSecrets` mit allen Schlüsseln erforderlich, weil die alten Blobs dem bisherigen
Konto gehören).

### Aufruf aus `install-all.ps1`

Die Positionen 0–3 (`ServiceName`, `PublishPath`, `InstallPath`, `DisplayName`) entsprechen der Spec-Vorlage. Die
Vorlagen-Parameter `WebAppUrl` und `WebAppApiKey` (Klartext) entfallen: der Watcher hat keinen Notify-Endpunkt, und
Geheimnisse werden nur als SecureString angenommen. Danach folgen `Environment` (Position 4) und `ServiceAccount`
(Position 5). Schalter (`-Uninstall`, `-StartService`) und Geheimnisse übergibt `install-all.ps1` (#37) per
Skriptblock mit benannten Parametern bzw. als SecureString-Argumente (in PowerShell-Remoting verschlüsselt übertragen).

### Tests

`src/windows/deploy/tests` (Pester 5): alle Windows-Befehle (sc.exe, Dienst-/WMI-Abfragen, Registry, ACL, DPAPI, lokale
Gruppen, secedit, geplante Aufgaben) sind gemockt; die Tests laufen unter `pwsh` auf macOS und im CI-Job `pester`.
Gegen ein echtes Windows ist das Skript noch nicht gelaufen (zuerst `lab.local`); die nativen Aufrufe der
Handle-Kette (`NtCreateFile`, `GetFinalPathNameByHandleW`, `GetSecurityInfo`, `SetSecurityInfo`) sind nur übersetzt,
nicht ausgeführt.
