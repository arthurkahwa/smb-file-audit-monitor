# Security Guide — SmbFileAuditMonitor

## 1. Tamper-Evidence (Anhang-only Ledger)

SQL Server 2022 Ledger erstellt einen kryptografischen Hash pro Zeile, kombiniert diese in Merkle-Bäumen pro Transaktion und verkettet sie zu einer Blockchain-ähnlichen Struktur.

**Wie es funktioniert:**
- Jede Einfügung wird gehasht. Hashes werden zu Merkle-Bäumen kombiniert.
- SQL Server generiert periodisch einen Datenbank-Digest (Root-Hash des Ledgers).
- Bei der Verifikation werden die Hashes aus den tatsächlichen Daten neu berechnet und mit den vertrauenswürdigen Digests verglichen.
- Jede Änderung führt zu einem Fehlschlag — **vorausgesetzt, der Digest selbst ist unabhängig von dem, der die Änderung vorgenommen hat**.

## 2. Digest-Speicherung: On-Prem WORM

Automatische Digest-Upload-Unterstützung gibt es **nur für Azure Storage**. Diese Bereitstellung läuftOn-Premises:

- **Ziel**: On-Prem WORM-Dateifreigabe (`\\WORM01\LedgerDigests`)
- **Mechanismus**: `sys.sp_generate_database_ledger_digest` wird vom WebApp-Host-Dienst im 30-Minuten-Takt aufgerufen
- **Sicherheitsparameter**: 30-Minuten-Fenster zwischen Digests — Tampering innerhalb dieses Fensters ist nicht erkennbar

## 3. Ledger-Verifikationsbetrieb

- **Geplant**: Alle 6 Stunden (`LedgerVerificationService`)
- **Manuell**: `POST /api/ledger/verify`
- **Ergebnis**: `LedgerVerificationRecords` (erfolgreich/fehlgeschlagen, Dauer, Quelle, Fehlerdetail)
- **Bei Fehlschlag (Manipulation detected)**:
  1. `LedgerTamperAlert` über SignalR an alle Admins pushen
  2. Kritischer Serilog-Ereignis schreiben
  3. Optional: E-Mail/APNs senden

## 4. SQL Server Audit

Erfasst:
- Alle `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `EXECUTE` gegen das Audit-Schema
- Alle `ALTER`, `DROP`, Schema-Änderungen (`DATABASE_PERMISSION_CHANGE_GROUP`, `SCHEMA_OBJECT_CHANGE_GROUP`)
- Login/Erfolg und -Fehlschlag (`SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP`, `FAILED_DATABASE_AUTHENTICATION_GROUP`)

Schreibt die SQL-Audit auf das **Windows-Sicherheitsprotokoll oder eine schreibgeschützte Zieldatei auf einem separaten Volumen** — bewusst nicht in die gleiche Datenbank, die sie protokolliert.

## 5. Least-Privilege-Modell

| Rolle | Berechtigungen |
|---|---|
| `role_watcher` | INSERT auf `FileAuditEvents` + `FileAuditEventScores`, EXECUTE auf Ingestionsprozedur — nichts weiter |
| `role_webapp` | SELECT + EXECUTE auf Leseprozedenzen, INSERT/UPDATE nur auf Betriebs-Tabellen, nie auf der Ledger-Faktentabelle |
| `sysadmin` | Wird für den Routinebetrieb **nicht verwendet** |

## 6. TDE und Backup-Integrität

- **TDE** (Transparent Data Encryption) zum Schutz ruhender Daten
- **Backups**: Ledger-Metadaten sind in normalen Backups enthalten; verifizierte Kopien mit den gleichen Digests beweisen Backup-Integrität

## 7. Incident Response Runbook: Tamper-Alarm

1. **Isolieren**: WebApp-Instanz sofort aus dem Verkehr ziehen
2. **Sichern**: Alle Digest-Dateien vom WORM-Ziel lokal sichern
3. **Vergleichen**: Lokale Digests gegen WORM-Ziel prüfen
4. **Identifizieren**: Durch die Ledger-Ansicht die divergierende Transaktion finden
5. **Wiederherstellen**: Von einer verifizierten Backup kopie restoren
6. **Melden**: Dokumentieren und nach den Compliance-Vorgaben melden

## 8. Retention vs. append-only

`FileAuditEvents` ist für die vollständige Compliance-Zeitspanne erhalten und wird **nicht** zeilenweise bereinigt. Retention erfolgt durch **Archivierung**:
1. Geplante Aufgabe exportiert Zeilen älter als das Retentionsfenster plus die Abdeckungs-Digests auf immutable Kalt-Speicher
2. Erst danach (falls Speicherdruck erfordert) wird die Tabelle neu aufgebaut — niemals stillschweigend entfernt

`FileAuditEventScores` (reguläre Tabelle) kann auf dem ursprünglichen Zeitplan bereinigt werden, da Scores abgeleitete Daten sind.

## 9. Privilegierte-Administrator-Vertrauensgrenze (Component 10.11)

**Wer kombiniert Datenbank-Host und Digest-Custody**: Dieselben Administratoren, die die Datenbank und das WORM-Ziel verwalten.

**Was der Ledger/Schutz NICHT erkennt**: Manipulation durch eine Person, die beide Zugriffsberechtigungen hat. Ein Administrator, der sowohl Daten als auch Digests kontrollieren kann, kann passende Digests nach Regenerierung manipulieren.

**Akzeptanzbegründung**: In einer Organisation dieser Größe ist eine vollständige Trennung der duties nicht praktikabel. Das mechanische WORM-Eigentum (einmal schreiben, nie ändern) gilt immer noch und ist es wert, zu haben — auch wenn die zweite Partei fehlt.
