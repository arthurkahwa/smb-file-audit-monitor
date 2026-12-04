# Locked Architectural Decisions

Read before proposing changes to these areas. Last updated 2026-10-17.

- **Environment parity**: one codebase for both forests; group names carry no
  domain prefix, LDAP binds by domain name, only five config keys differ per
  environment
- **Database**: Docker SQL Server on Ubuntu (dev) vs. native Windows Server
  (prod); one `init-database.sql` script handles both via
  `SERVERPROPERTY('HostPlatform')` detection
- **DDL-Quelle und Zeitstempel-Namen (2026-10-19, Issue #10)**: Maßgeblich
  ist die Implementierungskopie `src/windows/sql/init-database.sql`; die Spec-Fassung
  `database/init-database.sql` bleibt unverändert als Referenz. Alle
  Zeitstempel-Bezeichner „…At“ heißen dort „…On“ (Spalten, Indizes,
  Prozedurtext); nur reguläre Tabellen betroffen, das Ledger
  `FileAuditEvents` bleibt unverändert. Bestehende Datenbanken werden mit dem
  idempotenten Skript `src/windows/sql/migrations/001-rename-at-to-on.sql` migriert
- **Ledger digests**: Azure automatic upload is unavailable; the web app
  generates digests via `sys.sp_generate_database_ledger_digest` on a
  30-minute schedule, written to a WORM share
- **Platform isolation**: Windows-only APIs are isolated behind interfaces
  with fake implementations for Mac-side unit testing; WatcherService targets
  `net8.0-windows`, shared/engine code targets `net8.0`
- **Testcontainers**: requires Rosetta 2 on Apple Silicon
  (`--platform=linux/amd64`); Azure SQL Edge retired Sept 2025 and no ARM64
  SQL Server image exists
- **GDPR/DSGVO posture**: security-first retention (not erasure-by-default):
  per-user attribution retained for the 3-year statutory window (BGB
  §§ 195/199), erasure exempt under Art. 17(3), crypto-shred runs only after
  `usp_MarkExpiredSubjectsShredEligible` confirms eligibility, and an
  Art. 13 privacy notice stands in place of co-determination
- **Identity leak remediation**: all six previously ungoverned identity sinks
  are addressed — Serilog enricher, dead-letter payloads, on-disk spool, SQL
  Audit pre-image values, EF parameter logging, and OS Security Event Log
  scrubber
- **Tamper-evidence scope**: documented in Component 10.11 as covering
  application-layer tampering, compromised service accounts, external
  attackers, and accidental change — but NOT domain admins (two individuals
  per forest who control both the SQL/Docker host and the WORM store);
  acceptance transfers to successors by role
- **Data collection mechanism**: FileSystemWatcher + Windows Security Event
  Log correlation with GPO-managed SACLs. A kernel-mode minifilter driver was
  considered and rejected — crash-the-box risk against a two-person admin
  team is a major blocker, outweighing the correlation-window/real-time-block
  advantages
- **Production topology**: three separate box roles — IIS/web app host, SQL
  Server host, and one or more file servers, each a distinct machine.
  lab.local collapses the Windows-side roles (web app + watcher + monitored
  shares) onto a single machine, but SQL stays separate even in lab — a
  Dockerized SQL Server 2022 container on its own Ubuntu host
- **WebApp hosting**: IIS (ASP.NET Core Module), not a self-hosted Kestrel
  Windows Service, in both environments — per spec ("Web App deployment to
  IIS (Windows Auth + JWT dual scheme)")
- **SQL auth mode** (geändert 2026-12-03, #37): Integrated Security (Kerberos) in
  allen Umgebungen, auch im Lab. Der Linux-SQL-Server des Labs erhält dafür ein
  AD-Dienstkonto mit Keytab (`src/windows/deploy/lab/`); die frühere Lab-Ausnahme
  mit SQL-Logins und Passwort aus DPAPI entfällt. Kein SQL-Passwort existiert.
- **Installer self-healing scope** (deploy/): limited to infrastructure
  plumbing (sqlcmd, IIS role, Hosting Bundle, SPN best-effort). Deliberately
  NOT self-healed: WinRM enablement (no remote Enable-PSRemoting over WMI),
  SQL login/role grants, and certificates (never falls back to self-signed;
  fails with remediation steps instead)
- **Event-Log-Scrubber (2026-10-20, Issue #25)**: Windows kann keine
  Einzeleinträge aus dem Security-Log löschen; die Spec-Vorgabe „Einträge per
  EventLog-API löschen“ ist nicht umsetzbar. Entscheidung: Der Watcher führt
  ein Wasserzeichen „bestätigt bis RecordId“ über einen lückenlosen Präfix des
  Scrub-Journals (nur Einträge, deren Ereignisse dauerhaft im Spool liegen).
  Ein Eintrag zählt, wenn er älter als der Sicherheitsabstand (Standard 24 h)
  und im Ledger des EIGENEN Servers bestätigt ist
  (`usp_Watcher_ConfirmEventKeys`, nie fremde Server), oder als Rauschen
  (nicht zugeordnet, fremde Freigaben wie C$/ADMIN$) älter als die Altersgrenze
  (Standard 30 Tage). Die zerstörende Aktion ist Opt-in (`ClearEnabled`,
  Standard aus) und läuft nur, wenn das gesamte Log höchstens bis zum
  Wasserzeichen reicht und der Spool leer ist; sonst bleibt es beim Bericht.
  Ablauf des Leerens in vier Schritten: (1) `wevtutil epl` exportiert das Log
  ohne es zu leeren, (2) die höchste RecordId der Exportdatei muss ≤ Wasserzeichen
  sein (sonst kein Leeren; unlesbar = Lauf fehlgeschlagen, kein Leeren),
  (3) erneuter Abgleich des neuesten RecordId unmittelbar vor dem Leeren,
  (4) `wevtutil cl Security /bu:<Restdatei>` leert und sichert in einem Schritt,
  danach wird auch die Restdatei geprüft. Restrisiko (ehrlich): Zwischen (3)
  und (4) kann ein Eintrag eintreffen; er wird nie still verloren, sondern steht
  in der Restdatei. Liegt dort eine RecordId > Wasserzeichen (oder ist die
  Restdatei unlesbar), gilt der Lauf als `DataAtRisk`: hochkritischer Alarm
  (`IScrubAlertSink`) und Protokoll mit RecordId-Bereich (ohne Identität) in
  `EventLogScrubRecords` (Spalten `Outcome`, `RiskFromRecordId`,
  `RiskToRecordId`); die Nachverarbeitung aus der Restdatei erfolgt manuell
  bzw. über einen späteren Replay-Pfad. Das Archivverzeichnis wird über die
  gesamte Pfadkette ab konfigurierter Vertrauenswurzel (Standard %ProgramData%)
  mit der Secret-Pfadkettenprüfung validiert, vor jedem wevtutil-Aufruf erneut,
  und die entstandene Datei wird bestätigt. Die Exportdatei
  (enthält Klaridentitäten) wird in jedem Pfad gelöscht (auch halb geschriebene
  bei Fehlern, auch bei Abbruch) und das Verschwinden geprüft; bleibt sie,
  alarmiert `IScrubAlertSink`. Nur die Restdatei bleibt (bei DataAtRisk
  Beweisstück) und wird nach `ExportRetentionDays` (Standard 30) gelöscht,
  und zwar nur Dateien nach Scrubber-Namensmuster im geprüften Verzeichnis.
  Jeder Lauf
  wird über `usp_Watcher_RecordScrub` in `EventLogScrubRecords` protokolliert;
  das direkte INSERT-Recht von `role_watcher` darauf entfällt (Migration 006)
- **Ordner-Anlagen attribuieren (2026-12-02, Issue #57, Option C)**: Die
  Freigaben-SACL erhält zusätzlich „Jeder, Erfolg, ListDirectory, nur Ordner
  (ContainerInherit)“. `mkdir` öffnet den neuen Ordner nur mit Lesezugriff;
  das dabei geschriebene 4656 (Maske `0x100081`) ist der einzige
  Benutzernachweis (AddSubdirectory am Elternordner wird von Windows nicht
  protokolliert, Option B im Lab wirkungslos). Der Korrelator paart ein
  Ordner-Create mit einem Lese-4656/4663 am selben Pfad (`Matched`) und
  verwirft ungepaarte Lese-Ereignisse auf Ordnern immer, auf Dateien nur ohne
  `EnableReadAuditing`; auf Dateien zählt als Auflisten nur eine reine
  Ordner-Öffnung (Maske höchstens ListDirectory, Traverse, ReadEa,
  ReadAttributes, SYNCHRONIZE). Absicherung (Sicherheitsprüfung): Die
  Ordner-Eigenschaft wird beim Eingang bestimmt; wurde der Pfad im Zeitraum
  angelegt, gelöscht oder umbenannt, oder ist die Freigabe nicht auflösbar,
  bleibt das Lesen erhalten (kein Unterdrücken von Dateilesen durch Austausch
  gegen einen Ordner). Im Abgleich (Reconciliation, Rescan) belegt ein Lesen
  keine Ordner-Anlage, weil dort nur die Änderungszeit des Ordners bekannt ist;
  nachgetragene Ordner-Anlagen bleiben ohne Subjekt. Die SACL-Prüfung verlangt den Eintrag;
  `src/windows/deploy/set-share-sacl.ps1` setzt ihn. Preis: zusätzliche
  Security-Log-Ereignisse bei jedem Durchsuchen (Messung in ENVIRONMENT.md).
- **Live-Abonnement des Security-Logs (2026-12-03, Issue #64)**: Die
  Startgrenze wird über ein EventBookmark gesetzt, nie über `EventRecordID` im
  XPath-Filter: Ein Abonnement mit RecordId-Filter liefert auf Windows Server
  2016 keine neuen Ereignisse (gemessen auf util01).
- **Gesamtinstaller und Dienstkonten (2026-12-03, #37)**:
  - Alle Dienste laufen unter gMSAs, keine Passwörter: je Dateiserver ein eigenes
    Watcher-gMSA, ein gMSA für den IIS-App-Pool. Abrufberechtigt ist nur das
    Computerkonto des eigenen Hosts (direkt, ohne Gruppe); ein von mehreren Hosts
    abrufbares gMSA lehnt der Installer ab (Trennung der Server, keine DC-Rechte für
    Konten, die Mitgliedsserver abrufen können). Jede Server-Zeile wird nur an den
    Login ihres eigenen Servers gebunden.
  - Der KDS-Stammschlüssel ist eine einmalige Domänen-Voraussetzung, kein
    Installer-Schritt (Lab: zurückdatiert, Produktion: 10 Stunden warten).
  - `src/windows/deploy/install-all.ps1` ersetzt `install-lab.ps1` und die
    Spec-Entwürfe `SPEC/deploy/install-*.ps1`. Er läuft lokal auf jedem Host (Rollen
    aus dem Manifest), nicht über WinRM, weil eine Remote-Sitzung kein Kerberos-Ticket
    für den SQL Server weiterreicht. Er legt SQL-Logins und Rollen selbst an
    (abweichend vom Spec-Entwurf, der das nur prüfte): das ausführende Konto ist ohnehin
    sysadmin, und nur so ist die Installation unbeaufsichtigt.
  - Benutzerrechte auf Domänencontrollern: nur in Rechten, die die Default Domain
    Controllers Policy bereits festlegt, wird die SID dort ergänzt; nicht festgelegte
    Rechte werden lokal vergeben (eine neue GPO-Zeile würde das Recht auf allen DCs auf
    das gMSA beschränken).
  - Installer-Daten (letzter geprüfter Stand mit SHA-256-Prüfsummen, Sicherungen) und
    Web-App-Geheimnisse liegen in eigenen Verzeichnissen neben
    `%ProgramData%\SmbFileAuditMonitor` (dort hat das Watcher-Konto Vollzugriff).
  - Web-App: LDAP-Dienst-Bind ohne Bind-Geheimnisse über Negotiate als App-Pool-gMSA;
    die Geheimnisse `LdapBindUser`/`LdapBindPassword` sind optional.
