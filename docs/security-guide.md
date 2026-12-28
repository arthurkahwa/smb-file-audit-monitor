# Sicherheitsleitfaden

## 1. Wie die Manipulationserkennung funktioniert

`dbo.FileAuditEvents` ist eine append-only Ledger-Tabelle (`LEDGER = ON (APPEND_ONLY = ON)`): UPDATE und DELETE sind für alle Konten ausgeschlossen. SQL Server verkettet jede Transaktion in Blöcken (Hash-Baum) und kann daraus einen Datenbank-Digest bilden (`sys.sp_generate_database_ledger_digest`). Wird ein Digest außerhalb der Datenbank aufbewahrt, kann `sys.sp_verify_database_ledger` später feststellen, ob die Daten seitdem verändert wurden. Überprüfbar sind Ledger-Sichten wie `sys.database_ledger_blocks`.

Grenze: Manipulation zwischen zwei Digests ist erst mit dem nächsten Digest feststellbar; bei Standard 30 Minuten (`LedgerSettings:DigestIntervalMinutes`) bleibt ein Restfenster. Dieses Fenster gehört in die DPIA.

## 2. Digest-Ablage

Automatischer Digest-Upload existiert nur für Azure. Hier erzeugt die Web-App die Digests (`LedgerDigestService`) und schreibt sie über `FileDigestStore` in `LedgerSettings:DigestStorageTarget`: ausschließlich `CreateNew`, nie überschreiben oder löschen; Dateinamen sind nach Zeit sortierbar. Das Verzeichnis muss ein schreibgeschütztes bzw. Write-once-Ziel sein, damit ein Administrator der Datenbank die Digests nicht nachträglich ändern kann. Diese Eigenschaft liefert das Ziel (Freigabe, Speichersystem), nicht die Anwendung. Ein fehlendes oder nicht beschreibbares Ziel ist ein Fehler, der die Manipulationserkennung aufhebt, und muss im Betrieb überwacht werden (Seite „Sicherheit“, Metrik `smbaudit.ledger.verifications`).

## 3. Ledger-Prüfung betreiben

- Zeitplan: erste Prüfung `StartupVerificationDelaySeconds` (60) nach dem Start, dann alle `VerificationIntervalHours` (6).
- Auf Anforderung: `POST /api/ledger/verify` (nur `FileAuditAdmins`) oder Schaltfläche auf der Seite „Sicherheit“.
- Ergebnisse: `GET /api/ledger/status` (`LastResult` = `Unknown`, `Passed` oder `TamperDetected`), `GET /api/ledger/history`, Tabelle `LedgerVerificationRecords`.
- Bei Fehlschlag sendet die Web-App eine Meldung an alle verbundenen Clients (SignalR; iPad zeigt `TamperAlertView`), wenn `LedgerSettings:AlertOnVerificationFailure` gesetzt ist.
- Berechtigung: `role_webapp` hat `VIEW LEDGER CONTENT`, mehr nicht.

## 4. SQL Server Audit

`init-database.sql` legt `FileAuditDb_Audit` (Datei-Ziel, 1024 MB je Datei, 32 Dateien, `ON_FAILURE = FAIL_OPERATION`) und `FileAuditDb_AuditSpec` an: SELECT, INSERT, UPDATE, DELETE, EXECUTE auf dem Schema `dbo` für `public` sowie `SCHEMA_OBJECT_CHANGE_GROUP`. Pfad: `C:\SQLAudit\` (Windows) bzw. `/var/opt/mssql/audit/` (Linux, nur als Volume sinnvoll). Der Pfad darf nicht die Digest-Ablage sein, weil Audit-Einträge Betroffene benennen können und eine unveränderliche Ablage das spätere Crypto-Shredding unterlaufen würde.

## 5. Rollenmodell (kleinste Rechte)

- `role_watcher`: schreibt nur über Prozeduren `usp_Watcher_*`; auf `FileAuditEvents` per DENY kein SELECT, INSERT, UPDATE, DELETE; kein ALTER auf `dbo`. Der Server-Eintrag ist an den SQL-Principal gebunden (Migration 003, `usp_Admin_BindServerPrincipal`); bestätigt wird nur der eigene Server.
- `role_webapp`: liest die Tabellen, schreibt `AppAuditLog`, Verwaltungstabellen und `AppSettings`; DENY auf UPDATE/DELETE von `FileAuditEvents`; kein ALTER auf `dbo`; Watcher-Prozeduren per DENY gesperrt; Dead-Letter-Verwaltung über `usp_Admin_*`.
- Routinebetrieb nutzt nie `sysadmin` oder `sa`. Die `sa`-Zugangsdaten aus `src/.env` sind eine Lab-Ausnahme für die Einrichtung.
- Anwendungsrollen: `FileAuditAdmins` (Verwalten, Prüfung auslösen, Dead-Letter bearbeiten, Server/Freigaben ändern, DSAR-Export, Einstellungen ändern), `SecurityAuditors` (lesen).
- Klarnamen (Issue #85): Beide Anwendungsrollen sehen in Ereignisprotokoll, Live-Feed, Filterliste (`GET /api/events/subjects`) und ML-Insights den Klarnamen aus `DataSubjects` (aufgelöst beim Lesen, nie im Ledger). Jede Herausgabe erzeugt einen Sammeleintrag `IdentitiesDisclosed` im `AppAuditLog` (ein Eintrag je Anfrage bzw. Hub-Verbindung, ohne Namen); ohne Protokolleintrag keine Namen. Wer Admin oder Auditor ist, sieht damit die Aktivität einzelner Beschäftigter namentlich: Mitgliedschaft in den Gruppen eng halten und regelmäßig prüfen. Die namentliche Mitarbeiterüberwachung erfordert vor Produktivbetrieb Betriebsrat bzw. Personalvertretung und DPIA (`docs/privacy-guide.md`, 1a).
- Authentifizierung: Negotiate im Browser, JWT über LDAPS für iPad/Mac (`/api/auth/login`, Anmeldungen gedrosselt: 5 Fehlversuche je 15 Minuten, Rate-Limit 10 je Minute). Antworten setzen `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; Hub-Verbindungen prüfen den Ursprung.
- JWT-Sperrliste: `POST /api/auth/logout` sperrt das eigene Token, `POST /api/admin/auth/revoke/{userName}` (nur `FileAuditAdmins`) alle bisher ausgestellten Token eines Benutzers. Die Sperren liegen in `dbo.JwtRevocations` und überstehen einen Neustart der Web-App; sie werden beim Start geladen. Ist die Tabelle nicht lesbar, werden Bearer-Token abgelehnt (fail closed). Gespeichert wird nur der Anmeldename eines Plattformbenutzers (wie im `AppAuditLog`), höchstens 24 Stunden; Token-Sperren verfallen mit dem Token.
- Geheimnisse: DPAPI-Secret-Store unter Windows, `dotnet user-secrets` auf dem Mac, nie `appsettings*.json`.

## 6. TDE und Sicherungen

TDE ist in `init-database.sql` (Schritt 1) vorbereitet, aber auskommentiert und im Lab nicht aktiviert. Wird sie aktiviert, sind Zertifikat und Schlüssel getrennt zu sichern, sonst ist keine Wiederherstellung möglich. Sicherungen sind nach der Wiederherstellung mit der Ledger-Prüfung gegen die Digests zu verifizieren. Ein Sicherungsprozess ist im Repository nicht umgesetzt; er ist Betriebsaufgabe.

## 7. Vorfallsablauf bei Manipulationsalarm

1. Isolieren: schreibenden Zugriff auf die Datenbank sperren (Watcher-Dienste anhalten, Web-App offline nehmen), nichts löschen oder reparieren.
2. Digests sichern: die Digest-Dateien aus `LedgerSettings:DigestStorageTarget` unverändert kopieren, Datenbank-Dateien und Audit-Dateien (Abschnitt 4) sichern.
3. Vergleichen: `LedgerVerificationRecords` und `GET /api/ledger/history` ansehen, mit den aufbewahrten Digests `sys.sp_verify_database_ledger` erneut ausführen; Ergebnis bestätigt oder verwirft einen Fehlalarm (z. B. fehlender Digest durch ein nicht beschreibbares Ziel).
4. Abweichende Transaktion bestimmen: über `sys.database_ledger_transactions`, `sys.database_ledger_blocks` und die Ledger-Sicht der Tabelle (`FileAuditEvents_Ledger`) die betroffene Transaktion samt Benutzer und Zeit bestimmen.
5. Wiederherstellen: aus einer Sicherung, die gegen die Digests geprüft wurde.
6. Melden: intern an die Verantwortlichen; ob eine Meldung an die Aufsichtsbehörde nach Art. 33 DSGVO nötig ist, entscheidet der Verantwortliche (siehe `docs/privacy-guide.md`).

Dieser Ablauf ist beschrieben, aber nicht geübt; im Lab sollte ein Test mit absichtlich veränderten Daten erfolgen, bevor er verbindlich wird.

## 8. Aufbewahrung und Append-only

`FileAuditEvents` ist append-only; Löschen ist nicht vorgesehen. Die Aufbewahrung wirkt auf die Klaridentität (Tabelle `DataSubjects`), nicht auf das Ledger: Nach `Privacy:Retention:RetentionDays` (Standard 1095) shreddert der tägliche `RetentionJob` die Klaridentität, sofern kein Legal Hold und kein offener Antrag entgegensteht (`docs/privacy-guide.md`, Abschnitt 6). Archivierung alter Partitionen: Migration `011-partition-extension.sql` erweitert die monatliche Partitionierung; ein Archivierungsprozess ist nicht implementiert.

## 9. Vertrauensgrenze privilegierter Administratoren

Die Manipulationserkennung schützt gegen Veränderungen auf Anwendungsebene, kompromittierte Dienstkonten, externe Angreifer und versehentliche Änderungen. Sie schützt nicht gegen Personen, die zugleich den Datenbankhost und die Digest-Ablage verwalten: In der vorgesehenen Betriebsumgebung sind das dieselben zwei Administratoren (Spec Component 10.11, `init-database.sql` Schritt 6). Solche Personen könnten Daten und die dazugehörigen Digests gemeinsam ersetzen. Das Risiko ist bewusst akzeptiert und geht per Rolle auf Nachfolger über; das ist ausdrücklich nicht als lückenlose Ende-zu-Ende-Garantie zu lesen. Wer die beiden Konten tatsächlich besitzt, ist nicht Teil dieses Repositorys und in der DPIA festzuhalten.
