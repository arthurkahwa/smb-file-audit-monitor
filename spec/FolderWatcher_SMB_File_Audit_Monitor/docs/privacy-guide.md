# Privacy Guide (GDPR/DSGVO) — SmbFileAuditMonitor

## 1. Rechtsgrundlage (Art. 6 DSGVO)

Die Überwachung der Dateisystemaktivität durch SmbFileAuditMonitor erfolgt auf Grundlage des **berechtigten Interesses** (Art. 6(1)(f) DSGVO) bzw. **gesetzlicher Verpflichtung** (Art. 6(1)(c) DSGVO).

- **Berechtigtes Interesse**: Prävention von Datendiebstahl, Sicherstellung der Integrität kritischer Geschäftsdaten, Nachweisbarkeit von Dateioperationen für Compliance-Zwecke.
- **Gesetzliche Verpflichtung**: Aufbewahrungspflichten nach Handelsgesetzbuch (HGB §§ 257, 147), Abgabenordnung (AO § 146).

Keine Einwilligung der Betroffenen ist erforderlich. Dies ist keine Wahl, sondern eine strukturelle Notwendigkeit einer Audit-Lösung.

## 2. DPIA (Datenschutz-Folgenabschätzung, Art. 35)

### 2.1 Beschreibung der Verarbeitung

| Merkmal | Beschreibung |
|---|---|
| Verantwortlicher | a+p Architekten |
| Verarbeitung | Erfassung und Speicherung aller Dateioperationen (Erstellen, Ändern, Löschen, Umbenennen) auf SMB-Freigaben |
| Betroffenenkreis | Alle Mitarbeiter von a+p Architekten mit Zugriff auf Dateifreigaben |
| Speicherdauer | 3 Jahre (BGB §§ 195/199), danach Crypto-Shred von DataSubject |
| Technology | SQL Server 2022 Ledger, ASP.NET Core, SwiftUI |
| Risikofaktor | Hoch — Verarbeitung personenbezogener Daten (Benutzernamen, Zugriffsmuster) |

### 2.2 Notwendigkeitsprüfung

Die Überwachung ist erforderlich, um:
- Integrität sensibler Geschäftsdaten zu gewährleisten
- forensische Nachweisbarkeit von Dateioperationen zu schaffen
- Compliance-Anforderungen (HGB, AO) zu erfüllen

### 2.3 Risikobewertung

| Risiko | Bewertung | Gegenmaßnahme |
|---|---|---|
| Unbefugter Zugriff auf Benutzernamen | Hoch | Zugriff nur auf `SecurityAuditor`-Scope beschränkt |
| Manipulation der Audit-Daten | Hoch | SQL Server Ledger (append-only), WORM-Digests |
| Unbeabsichtigte Offenlegung von Daten | Mittel | Pseudonymisierung in Ledger, Crypto-Shred nach Ablauf |
| Fehlkonfiguration der Audit-Richtlinie | Mittel | AuditConfigCheckRecord, automatische Konfigurationsprüfung |

### 2.4 Component 10.11 — Vertrauensgrenze privilegierte Administratoren

- Wer führt Datenbank-Host und Digest-Custody zusammen? Dieselben Administratoren.
- Was schützt der Ledger nicht? Manipulation durch eine Person mit beiden Berechtigungen.
- **Akzeptanz**: In einer Organisation dieser Größe ist eine vollständige Trennung nicht praktikabel. Mechanische WORM-Eigenschaft (einmal schreiben, nie ändern) bleibt erhalten.

## 3. ROPA (Registre der Verarbeitungstätigkeiten, Art. 30)

| Merkmal | Information |
|---|---|
| Name der Verarbeitung | Dateioperations-Audit auf SMB-Freigaben |
| Zweck | forensische Nachweisbarkeit, Compliance, Prävention von Datendiebstahl |
| Kategorien betroffener Personen | Alle Mitarbeiter |
| Kategorien personenbezogener Daten | Benutzernamen, Dateioperationen (Pfade, Aktionen, Zeitstempel) |
| Empfänger | Admin-Team, SecurityAuditors |
| Speicherdauer | 3 Jahre, danach Crypto-Shred |
| Technische Maßnahmen | Pseudonymisierung, Verschlüsselung (TDE), append-only Ledger |
| Organisatorische Maßnahmen | Zugriffsbeschränkung auf `SecurityAuditor`, Audit jeder Identitätsauflösung |

## 4. Mitarbeiter-Schreibweise (Transparenz, Arts. 13-14)

**Information für Mitarbeiter über die Überwachung der Dateioperations-Aktivität:**

Sehr geehrte Mitarbeiterinnen und Mitarbeiter,

im Rahmen unserer Compliance-Pflichten betreiben wir ein System zur Erfassung aller Dateioperationen auf unseren gemeinsamen Dateifreigaben. Dieses System protokolliert, wer auf welche Dateien zugreift (Erstellen, Ändern, Löschen, Umbenennen), und speichert diese Informationen sicher in einer abschnittssicheren Datenbank.

**Was wird erfasst:**
- Dateipfad (pseudonymisiert im Haupt-Protokoll)
- Aktion (Erstellen, Ändern, Löschen, Umbenennen)
- Zeitstempel
- Pseudonymisierter Benutzername

**Wer hat Zugriff:**
- Das Admin-Team (berechtigt durch `FileAuditAdmins`-Gruppe)
- SecurityAuditors (mit jedem Lookup protokolliert)

**Speicherdauer:**
3 Jahre nach dem letzten Zugriff. Danach wird die personenbezogene Identität durch Crypto-Shred gelöscht.

**Rechtsgrundlage:**
Berechtigtes Interesse (Art. 6(1)(f) DSGVO) und gesetzliche Aufbewahrungspflicht (§§ 257 HGB, 146 AO).

**Kontakt:**
Bei Fragen wenden Sie sich bitte an das Admin-Team oder Ihren Datenschutzbeauftragten.

## 5. Datenschutzrechte (DSAR)

| Recht | Handling im SmbFileAuditMonitor |
|---|---|
| Auskunft (Art. 15) | `POST /api/privacy/access/{subjectKey}` → Export aller Events + DataSubject-Daten als PDF |
| Berichtigung (Art. 16) | Nur über `SecurityAuditor`-Scope, jeder Lookup protokolliert |
| Löschung (Art. 17) | Nach 3-Jahres-Fenster → Crypto-Shred von DataSubject (Name, SID, DisplayName werden nullisiert). Ledger bleibt intakt (pseudonymisierte `SubjectId` bleibt). |
| Einschränkung (Art. 18) | Durch `LegalHold`-Flag auf `DataSubject` — wird nie deletion-eligible |
| Widerspruch (Art. 21) | Wird für den Audit-Umfang abgelehnt mit dokumentierter Begründung (Art. 17(3)) |

## 6. Datenminimierung

- **Lesen-Überwachung standardmäßig deaktiviert** (`EnableReadAuditing = false`) — lesende Zugriffe sind extrem laut und für Audit-Zwecke selten notwendig
- **Pfad-PII optional ausschaltbar** (konfigurierbare `ExcludePatterns` und `SensitiveDirectoryKeywords`)
- **EU/EEA-Datenresidenz**: Alle Daten verbleiben im Firmennetzwerk — kein Cloud-Flavor, kein Azure, keine grenzüberschreitende Übertragung

## 7. Keine Betriebsrat

Es besteht kein Betriebsrat bei a+p Architekten. Daher gilt § 87 BetrVG (Mitbestimmung bei technischer Überwachung) **nicht**. An seiner Stelle tritt eine **Art. 13-Durchsichtigkeitsmitteilung** (siehe Abschnitt 4).
