# Bereitstellung und Lab-Testkit

Skripte für die Installation des Watcher-Dienstes und den Windows-Test in der Lab-Umgebung (Teil von #22).
Alle Umgebungswerte kommen aus Parametern, einem nicht versionierten Manifest oder der nicht versionierten
`src/.env`; im Code stehen keine Domänen-, Host-, Freigabe- oder Kontonamen.

| Datei | Zweck |
|---|---|
| `install-service.ps1` | Installer des Dienstes (Dienst, Rechte, Verzeichnisse, DPAPI-Geheimnisse); Parameter siehe Hilfe im Skript |
| `install-lab.ps1` | Einmalige Lab-Installation: liest `lab.manifest.psd1`, fragt Fehlendes und alle Geheimnisse ab, ruft `install-service.ps1` auf |
| `lab.manifest.example.psd1` | Vorlage für `lab.manifest.psd1` (von git ausgeschlossen, keine Geheimnisse) |
| `smoke-test.ps1` | Rauchtest: Erstellen, Ändern, Umbenennen, Verschieben, Löschen unter `<Freigabe>\_smoke\<Lauf-Id>` |
| `verify-smoke-test.ps1` | Ledger-Prüfung eines Rauchtest-Laufs: Aktionen, Zuordnung, SubjectId |
| `sql/lab-prepare-watcher.sql` | Lab-DB: SQL-Login des Watchers, Server-Zeile, Freigabe |
| `sql/smoke-ledger-rows.sql` | Abfrage der Ledger-Einträge eines Laufs (für `verify-smoke-test.ps1`) |
| `tools/labsql.sh` | SQL-Skript vom Mac aus per SSH und sqlcmd-Container auf dem Docker-Host gegen die Lab-DB ausführen |
| `tests/` | Pester-5-Tests (alle Windows-Befehle gemockt; laufen unter `pwsh` auf macOS und in CI) |

Alle PowerShell-Skripte laufen unter Windows PowerShell 5.1 (UTF-8 mit BOM, keine typografischen Anführungszeichen).

## Windows-Test auf util01 (lab.local)

Testserver ist `util01` (Windows Server 2016, Domänencontroller von `lab.local`) mit der überwachten Freigabe
`\\UTIL01\folderwatcher`; die Lab-DB `FileAuditDb` läuft im Container auf `util02`. Die konkreten Werte stehen nur in
`lab.manifest.psd1` (auf dem Testserver) und `src/.env` (auf dem Mac).

### 1. Dienst veröffentlichen (Mac)

Self-contained für `win-x64`, damit auf dem Testserver keine .NET-10-Runtime nötig ist:

```bash
rm -rf out/testkit
dotnet publish src/windows/SmbFileAuditMonitor.WatcherService -c Release -r win-x64 --self-contained true -o out/testkit/watcher
cp src/windows/deploy/install-service.ps1 src/windows/deploy/install-lab.ps1 src/windows/deploy/smoke-test.ps1 \
   src/windows/deploy/verify-smoke-test.ps1 src/windows/deploy/lab.manifest.example.psd1 out/testkit/
mkdir -p out/testkit/sql && cp src/windows/deploy/sql/*.sql out/testkit/sql/
```

Das Kit enthält keine Geheimnisse.

### 2. Kit auf den Testserver kopieren

`out/testkit` z. B. nach `\\UTIL01\folderwatcher\_testkit` kopieren, dann auf util01 als Administrator in
Windows PowerShell 5.1:

```powershell
Copy-Item \\UTIL01\folderwatcher\_testkit C:\Temp\sfam-testkit -Recurse -Force
Set-Location C:\Temp\sfam-testkit
Get-ChildItem -Recurse | Unblock-File
```

### 3. Datenbank vorbereiten (Mac)

Voraussetzung: `src/windows/sql/init-database.sql` und die Migrationen `src/windows/sql/migrations/002`–`010` sind angewendet.
`tools/labsql.sh` liest die Zugangsdaten aus `src/.env` (`SQL_PASSWORD`, `SQL_USER`, `SQL_DATABASE`, `SQL_PORT`) und
braucht den SSH-Host des Docker-Hosts (`-H util02` oder `LABSQL_SSH_HOST` in `src/.env`):

```bash
# Migrationen (je Datei, idempotent)
for f in src/windows/sql/migrations/0{02..10}-*.sql; do src/windows/deploy/tools/labsql.sh -H util02 "$f" || break; done

# Watcher-Login, Server-Zeile und Freigabe; das Passwort kommt aus SQL_WATCHER_PASSWORD in src/.env
src/windows/deploy/tools/labsql.sh -H util02 -p WATCHER_PW=SQL_WATCHER_PASSWORD \
    -v WATCHER_LOGIN=sfam_watcher -v MACHINE=UTIL01 -v 'UNC=\\UTIL01\folderwatcher' \
    -v 'LOCALPATH=C:\Shares\folderwatcher' -v SHARE_NAME=folderwatcher \
    src/windows/deploy/sql/lab-prepare-watcher.sql
```

Hinweise zu sqlcmd:

- Immer mit `-I` (`QUOTED_IDENTIFIER ON`) aufrufen; Ledger-Tabellen, gefilterte Indizes und berechnete Spalten
  verlangen es. Die Skripte setzen es zusätzlich selbst in jedem Batch. `labsql.sh` übergibt `-I` immer.
- `sqlcmd -i /dev/stdin` liest im Container nichts. `labsql.sh` schreibt das Skript deshalb zuerst in eine Datei im
  Container und liest diese mit `-i`.
- Geheimnisse nie mit `-v` übergeben (stehen dann in der Befehlszeile). `labsql.sh -p NAME=QUELLE` überträgt den
  Wert über die Standardeingabe und setzt ihn im Container als Umgebungsvariable, die sqlcmd für `$(NAME)` einsetzt.
  Unter Windows entsprechend `$env:WATCHER_PW` setzen und `sqlcmd ... -I -i sql\lab-prepare-watcher.sql` aufrufen.

### 4. Dienst installieren (util01, Administrator)

```powershell
Copy-Item .\lab.manifest.example.psd1 .\lab.manifest.psd1
notepad .\lab.manifest.psd1     # ServiceAccount, SqlServer, TrustServerCertificate = $true (selbstsigniert) ...
.\install-lab.ps1 -WhatIf -Verbose
.\install-lab.ps1 -Verbose
```

`install-lab.ps1` fragt das Passwort des Dienstkontos (nicht bei LocalSystem/gMSA) und des SQL-Logins ab und erzeugt
für diesen einen Server zufällige HMAC-Schlüssel (`GenerateHmacKeys = $false`: Schlüssel werden abgefragt).
Geheimnisse im Manifest lehnt das Skript ab. Auf einem Domänencontroller setzt `install-service.ps1` die
Gruppenmitgliedschaft über ADSI und warnt, wenn die „Default Domain Controllers Policy“ die Benutzerrechte ohne das
Dienstkonto festlegt (#46); dann das Dienstkonto dort ergänzen. Ein zweiter Lauf ohne Änderungen muss nichts ändern
(Idempotenz; vorhandene Schlüssel bleiben, solange `install-service.ps1` nicht mit `-ReplaceSecrets` läuft).

### 5. Dienst prüfen

```powershell
Get-Service SmbFileAuditMonitor
Get-Content C:\ProgramData\SmbFileAuditMonitor\Watcher\logs\*.log -Tail 50
```

In der DB: Die Zeile in `MonitoredServers` für den Testserver hat `DbPrincipal = sfam_watcher` und einen aktuellen
`LastHeartbeatOn`.

### 6. Rauchtest (util01, als normaler Domänenbenutzer)

Nicht als Administrator oder Dienstkonto, damit die Zuordnung zu einem AD-Benutzer geprüft wird:

```powershell
C:\Temp\sfam-testkit\smoke-test.ps1 -SharePath \\UTIL01\folderwatcher
```

Das Skript gibt die Lauf-Id aus (`yyyyMMdd-HHmmss`, UTC), z. B. `20261022-151644`, und wartet zwischen den Operationen
3 s (`-PauseSeconds`). Erwartet im Ledger, in dieser Reihenfolge der Ereigniszeit (`Timestamp`):

1. `Create` Laufordner `_smoke\<Lauf-Id>` – `Inferred` oder `NoSubject`
2. `Create` `rauchtest.txt` – `Matched`
3. `Update` `rauchtest.txt` – `Matched`
4. `Rename` `rauchtest-umbenannt.txt`, `OldFilePath` `rauchtest.txt` – `Matched`
5. `Create` `ordner` – `Inferred` oder `NoSubject`
6. `Move` `ordner\rauchtest-verschoben.txt`, `OldFilePath` `rauchtest-umbenannt.txt` – `Matched`
7. `Delete` `ordner\rauchtest-verschoben.txt` – `Matched`

Ordner-Anlagen tragen keinen eigenen Benutzernachweis: Die SACL der Freigabe überwacht nur Schreiben, Löschen,
Berechtigungen ändern und Besitz übernehmen, und das Anlegen eines Ordners öffnet nur mit Lesezugriff, sodass das
Security-Log dafür kein Ereignis schreibt (#57). Sie erscheinen daher als `Inferred` (Nachweis über den Elternordner)
oder `NoSubject` (Platzhalter-Subjekt). Das Verschieben in den Unterordner erscheint als ein `Move` mit altem Pfad.
Die Ids folgen der Ingest-Reihenfolge: `NoSubject`-Einträge kommen erst nach Ablauf der Korrelationsfrist und stehen
daher oft hinter späteren Dateioperationen. Beim ersten Lauf entsteht zusätzlich `Create` `_smoke` (`Inferred`); dieser
Eintrag liegt außerhalb des Laufordners und wird nicht geprüft.

### 7. Ledger prüfen

Etwa 30 s warten (Korrelation, Spool, Upload). Dann entweder auf dem Testserver mit Datenbankverbindung:

```powershell
.\verify-smoke-test.ps1 -RunId 20261022-151644 `
    -ConnectionString 'Server=<sqlserver>,1433;Database=FileAuditDb;Encrypt=True;TrustServerCertificate=True' `
    -Credential (Get-Credential)
```

oder vom Mac über den Docker-Host:

```bash
src/windows/deploy/tools/labsql.sh -H util02 -v RUNID=20261022-151644 src/windows/deploy/sql/smoke-ledger-rows.sql > /tmp/lauf.txt
pwsh src/windows/deploy/verify-smoke-test.ps1 -RunId 20261022-151644 -InputPath /tmp/lauf.txt
```

Geprüft wird: Unter `\_smoke\<Lauf-Id>` stehen genau die sieben erwarteten Einträge aus Schritt 6, jeder einmal
(unabhängig von der Id), ihre Ereigniszeiten folgen der Reihenfolge aus Schritt 6, jede Dateioperation ist `Matched`
(nur Ordner-Anlagen dürfen `Inferred` oder `NoSubject` sein; `-AllowedAttribution` erweitert das), kein zugeordneter
Eintrag gehört `UNKNOWN` oder `SYSTEM`, alle Einträge außer `NoSubject` tragen dieselbe `SubjectId`, `Rename` und
`Move` haben einen alten Pfad, und alle Pfade (auch alte) liegen im Laufordner. Ausgegeben wird nur die `SubjectId`, keine
Klaridentität. Exitcode 0 = bestanden, 1 = nicht bestanden.

Downtime-Reconciliation (manuell): Dienst stoppen, eine Datei auf der Freigabe anlegen, Dienst starten; die Datei
muss mit `AttributionState = Reconciled` nachgetragen werden.

### 8. Deinstallieren (util01, Administrator)

```powershell
.\install-service.ps1 -Uninstall              # Daten, Protokolle und Geheimnisse bleiben
.\install-service.ps1 -Uninstall -PurgeData   # inkl. Spool, Journal, Geheimnisse
```

Fehler mit Logauszug (ohne Benutzernamen) als GitLab-Issue melden.

## Tests

```bash
pwsh -NoProfile -Command 'Invoke-Pester -Path src/windows/deploy/tests -Output Detailed'
```

Die Tests mocken alle Windows-Befehle bzw. ersetzen `ssh` und `docker` durch Attrappen; sie berühren weder einen
Windows-Server noch eine Datenbank. In CI läuft der Job `pester` (Pester 5.6.1).
