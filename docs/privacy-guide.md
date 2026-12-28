# Datenschutzleitfaden (DSGVO)

Dieser Leitfaden beschreibt, was das System technisch tut, und enthält Vorlagen. Er ist keine Rechtsberatung. Die Vorlagen sind vor dem Produktivbetrieb vom Verantwortlichen auszufüllen, rechtlich zu prüfen und freizugeben (Go-live-Voraussetzung). Eingetragene Beispielwerte gibt es absichtlich nicht.

## 1. Was verarbeitet wird

- Ledger `FileAuditEvents` (append-only): Dateipfad (höchstens 1000 Zeichen, `PathTruncated` bei Kürzung), Aktion, `SubjectId` (Pseudonym), Zeitpunkt, Server, Freigabe, Zuordnungszustand, optional `ClientIpAddress` (nur mit `CollectionEngine:EnableFileShareAuditing`).
- `DataSubjects`: einzige Stelle mit Klaridentität (`UserName`, `DisplayName`, `Sid`), verknüpft über `SubjectKey` (HMAC der SID). Reservierte Subjekte `UNKNOWN` und `SYSTEM` werden nie gelöscht.
- Protokolle, Dead-Letter-Daten, Spool und Fehlermeldungen dürfen keine Klaridentität enthalten (Entscheidung „Identity leak remediation“ in `DECISIONS.md`). Der lokale Identitätspuffer des Watchers ist mit AES-256 verschlüsselt (`Privacy.PendingIdentityKey`).
- `AppAuditLog`: Verwaltungsaktionen der Web-App, ohne Klaridentität im Detail.

## 1a. Klarnamen in Web-Konsole und iPad-App (Nutzerentscheidung 2026-12-04, Issue #85)

Web-Konsole und iPad-App zeigen berechtigten Rollen (`FileAuditAdmins`, `SecurityAuditors`) überall, wo ein Subjekt erscheint (Ereignisprotokoll, Live-Feed, Filter, ML-Insights), den Klarnamen: Anzeigename, sonst `DOMÄNE\Konto`. Das ist eine **namentliche Überwachung von Beschäftigten**, keine anonyme Auswertung mehr.

- Die Speicherung bleibt pseudonymisiert: Das Ledger enthält nur `SubjectId`, die Klaridentität nur `DataSubjects` (3 Jahre, danach Crypto-Shred). Namen werden erst beim Lesen aufgelöst (ein Batch-Lookup je Anfrage); `EventDto`, SignalR-Nutzlasten und ML-Antworten tragen dafür das Feld `subjectName`.
- Geschredderte oder unbekannte Subjekte zeigen den Platzhalter „gelöschte Identität“. Nach dem Shred verschwindet der Name also auch aus allen Ansichten.
- Protokollierung: Jede Herausgabe von Namen steht im `AppAuditLog` als **ein Sammeleintrag** (`IdentitiesDisclosed`, Kontext und Anzahl der Subjekte, nie Namen) je Seitenabruf, je Filterliste, je ML-Abruf, je Gap-Replay und je Live-Feed-Verbindung, nicht je Zeile. Der Eintrag wird vor der Herausgabe geschrieben; scheitert er, gibt es keine Namen. Die gezielte Einzelauflösung (`POST /api/privacy/subjects/{id}/resolve`) bleibt davon unberührt.
- Anwendungslogs, Dead-Letter-Nutzlasten und Spool enthalten weiterhin keine Klaridentität.
- **Vor Produktivbetrieb erforderlich:** Beteiligung von Betriebsrat bzw. Personalvertretung (Betriebsvereinbarung zur Leistungs- und Verhaltenskontrolle) und eine abgeschlossene DPIA (Abschnitt 3); das Informationsschreiben (Abschnitt 5) muss die namentliche Einsicht benennen. Ohne diese Schritte darf das System nicht mit Klarnamen produktiv betrieben werden.

## 2. Rechtsgrundlage und Abwägung

Die Entscheidung des Projekts (`DECISIONS.md`): berechtigtes Interesse bzw. rechtliche Verpflichtung statt Einwilligung, weil eine Einwilligung im Beschäftigungsverhältnis nicht freiwillig wäre. Das Interesse (Nachvollziehbarkeit von Dateizugriffen, Schutz vor Manipulation und Datenabfluss) ist gegen die Interessen der Beschäftigten abzuwägen. Vorlage der Abwägung:

| Frage | Antwort des Verantwortlichen |
|---|---|
| Zweck der Verarbeitung | |
| Warum ist sie erforderlich, welche mildere Alternative wurde geprüft | |
| Welche Daten sind betroffen (siehe Abschnitt 1) | |
| Wer hat Zugriff (Rollen `FileAuditAdmins`, `SecurityAuditors`) | |
| Ergebnis der Abwägung, Datum, verantwortliche Person | |

## 3. DPIA-Vorlage (Art. 35)

Auszufüllen und vor dem Betrieb zu unterschreiben.

1. Beschreibung der Verarbeitung (Systemübersicht siehe `README.md`).
2. Notwendigkeit und Verhältnismäßigkeit: Datenminimierung (Abschnitt 8), Speicherbegrenzung (Abschnitt 6), Zweckbindung.
3. Risiken für Betroffene: Leistungs- und Verhaltenskontrolle, Zugriff Unbefugter auf die Klaridentität, Fehlzuordnungen (`Ambiguous`, `Inferred`), Restfenster der Manipulationserkennung (Digest-Intervall, Standard 30 Minuten).
4. Maßnahmen: Pseudonymisierung, Rollenmodell (`docs/security-guide.md`), Verschlüsselung (TDE ist optional und im Lab nicht aktiv), Zugriffsprotokoll.
5. **Vertrauensgrenze privilegierter Administratoren**: Wer Datenbankhost und Digest-Ablage gemeinsam verwaltet, ist im Betrieb zu benennen (vorgesehen: dieselben zwei Administratoren, Spec Component 10.11). Das daraus folgende Restrisiko und seine ausdrückliche, verhältnismäßige Akzeptanz sind hier festzuhalten.
6. Ergebnis und Freigabe: Datum, Unterschrift, Termin der nächsten Überprüfung.

## 4. Verzeichnis der Verarbeitungstätigkeiten (Art. 30), Vorlage

| Feld | Eintrag |
|---|---|
| Verantwortlicher / Ansprechperson | |
| Zweck | |
| Kategorien Betroffener | Beschäftigte, die auf überwachte Freigaben zugreifen |
| Kategorien Daten | Benutzername/SID (nur `DataSubjects`), Pseudonym, Dateipfad, Aktion, Zeitpunkt, optional Client-IP |
| Empfänger | Rollen `FileAuditAdmins`, `SecurityAuditors`; weitere: |
| Drittlandübermittlung | keine vorgesehen; zu bestätigen |
| Aufbewahrung | 1095 Tage Klaridentität (`Privacy:Retention:RetentionDays`), Ledger unveränderlich pseudonym |
| Technische und organisatorische Maßnahmen | siehe `docs/security-guide.md` |

## 5. Informationsschreiben an Beschäftigte (Art. 13 und 14), Vorlage

Inhalte, die enthalten sein müssen: Verantwortlicher und Kontakt; Zweck und Rechtsgrundlage; welche Daten erfasst werden (Dateiname, Aktion, Zeit, Benutzerkonto; in Web-Konsole und iPad im Klartext für berechtigte Rollen, gespeichert pseudonym); wer sie einsehen darf; Aufbewahrungsdauer; Rechte (Auskunft, Berichtigung, Löschung, Einschränkung, Widerspruch, Beschwerde bei der Aufsichtsbehörde); Hinweis, dass keine automatisierte Einzelentscheidung stattfindet und ML-Bewertungen nur als Hinweis für Prüfer dienen. Das Schreiben ist vor Inbetriebnahme zu verteilen.

Betriebsrat: Laut Spec besteht im Unternehmen keiner, § 87 BetrVG ist dort deshalb nicht anwendbar, und das Informationsschreiben tritt an die Stelle der Mitbestimmung. Sollte ein Betriebsrat entstehen, ist der Betrieb neu zu bewerten; mögliche Optionen sind eine nur aggregierte oder eingeschränkte Auswertung.

## 6. Pseudonymisierung und Crypto-Shredding

Das Ledger kennt nur `SubjectId`. `SubjectKey` ist ein HMAC der SID (`Privacy.SubjectKeyHmac`). Beim Shredding werden `UserName`, `DisplayName` und `Sid` in `DataSubjects` auf NULL gesetzt (`ErasedOn` wird gesetzt); die Ledger-Zeilen bleiben unverändert und sind danach nicht mehr einer Person zuzuordnen. So bleibt die Unveränderlichkeit des Ledgers erhalten.

Ablauf der Aufbewahrung: `RetentionHostedService` führt täglich (`Privacy:Retention`) den `RetentionJob` aus: Er listet Betroffene, deren Aufbewahrungsfrist (`RetentionDays`, 1095) abgelaufen ist, und shreddert sie. Blockiert wird das Shredding durch einen Legal Hold (`LegalHold`), einen offenen Betroffenenantrag und bei den reservierten Systemsubjekten (`ShredOutcome`); die Bilanz (berechtigt, geschreddert, blockiert) liefert der Lauf zurück. Mit `Privacy:Retention:Enabled = false` entfällt das automatische Shredding. Die Entscheidung zur 3-Jahres-Frist (BGB §§ 195, 199) und zur Ausnahme nach Art. 17 Abs. 3 steht in `DECISIONS.md` und ist im Zweifel rechtlich zu bestätigen.

## 7. Betroffenenrechte

`DataSubjectRequests` erfasst Anträge (`Access`, `Erasure`, `Rectification`, `Restriction`, `Objection`) mit Status `Open`, `InProgress`, `Fulfilled`, `Rejected` und Fälligkeit `DueOn` (Standard 30 Tage ab `RequestedOn`).

- Auskunft: `GET /api/privacy/subjects/{subjectId}/dsar` (nur `FileAuditAdmins`) liefert die Ledger-Ereignisse der Person.
- Auflösen einer `SubjectId` in eine Identität: `POST /api/privacy/subjects/{subjectId}/resolve`; die Rollenprüfung erfolgt im Resolver, Zugriffe und Abweisungen landen im `AppAuditLog`.
- Löschung: Crypto-Shredding wie in Abschnitt 6; ein Legal Hold oder offener Antrag blockiert.
- Fristen: Art. 12 DSGVO (ein Monat, verlängerbar); die Frist `DueOn` ist ein Hilfswert, der Verantwortliche überwacht sie.
- Ein Bedienablauf für Berichtigung, Einschränkung und Widerspruch ist in der Web-App nicht umgesetzt; die Anträge sind in der Tabelle zu führen.

## 8. Datenminimierung und Ablage

Umgesetzt: Pseudonymisierung, Pfadkürzung auf 1000 Zeichen, Klaridentität nur in `DataSubjects`, keine Identitäten in Protokollen und Metriken, Security-Log-Scrubber (siehe `docs/operations-guide.md`). In den Quellen nicht gefunden und deshalb hier nicht beschrieben: konfigurierbare Pfadschwärzung und Ausschlussverzeichnisse. Die Datenhaltung ist on-prem (SQL Server, Digest-Ablage); die Standorte der Server sind vom Verantwortlichen zu dokumentieren.
