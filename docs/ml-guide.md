# ML-Leitfaden

Stand: Issues #32 und #70. Die Web-App bewertet jedes Ledger-Ereignis und schreibt das Ergebnis in `FileAuditEventScores`. Das Append-only-Ledger `FileAuditEvents` wird dabei nur gelesen. Web-Konsole (Seite „ML“) und iPad („ML-Insights“) zeigen diese Werte.

## 1. Was die Bewertung erkennt (und was nicht)

Erkannt wird **ungewöhnliches Mengen- und Zeitverhalten je Pseudonym**:

- **Massenlöschung**: viele Löschungen eines Pseudonyms in kurzer Zeit (z. B. Ransomware, Sabotage).
- **Massenaktivität außerhalb der Geschäftszeit**: viele Änderungen nachts oder am Wochenende (z. B. Abfluss oder Verschlüsselung von Daten).
- **Abweichung vom eigenen Profil** (nur mit trainiertem Modell): ungewohnte Uhrzeit, bisher nicht genutzte Freigabe oder ein deutlich höheres Serienniveau als üblich.
- Kontext erhöht den Score, löst allein aber keinen Verdacht aus: außerhalb der Geschäftszeit, destruktive Aktion (Delete, Rename, Move, PermissionChange), sensibles Ziel (Dateityp oder Verzeichnis).

Grenzen, die Prüfer kennen müssen:

- **Lesezugriffe sind nicht im Ledger.** Erfasst werden Create, Update, Delete, Rename, Move und PermissionChange. Reines Kopieren (Lesen) großer Datenmengen bleibt daher unsichtbar.
- **Dienstkonten** (Backup, Synchronisation), die nachts viele Dateien ändern, werden als Massenaktivität markiert. Die Regel-Basislinie wirkt auch mit trainiertem Modell als Untergrenze. Solche Treffer sind erwartbare Fehlalarme.
- **Neue Mitarbeitende** haben kein Profil. Sie werden mit dem Gesamtprofil verglichen, eine neue Freigabe gilt bei ihnen nicht als auffällig.
- Das Modell lernt das Verhalten der letzten vier Wochen. **Ein Angriff, der sich langsam über Wochen aufbaut**, wird Teil des „Normalen“.
- Es gibt **keine Labels** (bestätigte Vorfälle). Deshalb existiert kein überwachter Risikoklassifikator; die Risikostufe wird aus dem Score abgeleitet.
- Scores sind **Hinweise für die Prüfung, keine Entscheidungen über Personen** (siehe `docs/privacy-guide.md`). Bewertet und angezeigt wird nur das Pseudonym (`SubjectId`); die Auflösung bleibt der Rolle `SecurityAuditors` vorbehalten.

## 2. Arbeitsweise

Der Bewertungsdienst (`MlScoringHostedService` in der Web-App) läuft 30 Sekunden nach dem Start an. Danach arbeitet er alle `ScoringIntervalSeconds` (30 s) einen Zyklus ab:

1. Ist ein Training fällig (Zeitplan) oder angefordert (`POST /api/ml/retrain`), wird zuerst trainiert.
2. Danach werden alle unbewerteten Ereignisse der letzten `BackfillDays` (30) in Stapeln zu 500 bewertet, älteste zuerst. Eingefügt wird idempotent: Hat ein Ereignis schon eine Zeile, bleibt sie unverändert.
3. Ereignisse, die jünger als 5 Sekunden sind, warten auf den nächsten Zyklus.

Entscheidung: Die Bewertung läuft zentral in der Web-App und nicht im Watcher (Spec-Vorschlag). Der Watcher hat aus Gründen der minimalen Rechte (Issue #17) keinen Lesezugriff auf das Ledger und braucht ihn für die Serienmerkmale doch. Zentral gilt außerdem ein Modell für alle Dateiserver. Lab und Produktion laufen identisch.

### 2.1 Merkmale

Je Ereignis werden in einem gleitenden Fenster von `BurstWindowMinutes` (10) Minuten die Ereignisse und Löschungen desselben Pseudonyms gezählt. Dazu kommen Ortszeit (`TimeZoneId`, Geschäftszeit `BusinessHoursStart`–`BusinessHoursEnd`, Mo–Fr), Aktionsart, Sensibilität des Ziels und die Abweichung vom Profil des Pseudonyms. Das Profil umfasst den Anteil der Aktivität je Stunde, die genutzten Freigaben und das 95. Perzentil der Serienzähler.

### 2.2 Regel-Basislinie (Kaltstart, Modellversion `rules-v1`)

| Regel | Score |
|---|---|
| Löschungen im Fenster / `MassDeleteThreshold` (50) | × 0,95 (ab 50 Löschungen: 0,95) |
| Ereignisse im Fenster / `BulkActivityThreshold` (300), Geschäftszeit | × 0,6 (Massenaktivität tagsüber höchstens „Medium“) |
| Ereignisse im Fenster / (`BulkActivityThreshold` / 3 = 100), außerhalb der Geschäftszeit | × 0,95 (ab 79 Ereignissen verdächtig) |
| Kontext: außerhalb Geschäftszeit 0,25 + destruktiv 0,15 + sensibel 0,2 | höchstens 0,6, also nie allein verdächtig |

Der Score ist das Maximum der Zeilen. Die Basislinie ist absichtlich stufenlos am oberen Ende: Jede Serie über dem Schwellwert erhält denselben Wert (0,95). Sie unterscheidet nicht zwischen 100 und 10 000 Ereignissen; legitime Massenläufe (Generatoren) sind daher über 3.2 auszunehmen. Eine Massenlöschung wird damit ab der 40. Löschung im Fenster verdächtig (0,76), ab der 48. kritisch.

### 2.3 Trainiertes Modell (Modellversion `kmeans-v1-<Zeitpunkt>-n<Anzahl>`)

- ML.NET-Pipeline: `NormalizeMeanVariance` → `KMeansTrainer` mit 8 Clustern. Der Rohscore ist der quadrierte Abstand zum nächsten Clusterzentrum.
- Kalibrierung auf 0–1 mit den Trainingswerten: bis zum Median 0, bis zum 99. Perzentil linear bis 0,5, darüber 0,5 + 0,5·(1 − e^(−(roh − p99)/(p99 − p50))).
- Endgültiger Score = Maximum aus Regel-Basislinie und Modell. Die Regeln bleiben die Untergrenze.
- Entscheidung: Die Spec schlägt `RandomizedPcaTrainer` vor. Er wurde verworfen, weil sein normierter Rekonstruktionsfehler Ausreißer entlang der Hauptkomponenten, also gerade Massenserien, mit 0 bewertete (Test `ModelOnlyTests`).
- Das Training ist deterministisch (fester Seed, ein Thread): Gleiche Historie ergibt dasselbe Modell und dieselben Scores.

### 2.4 Risikostufen

| Score | Stufe | Verdächtig |
|---|---|---|
| < 0,5 | Low | nein |
| 0,5 bis < Schwellwert | Medium | nein |
| Schwellwert (0,75) bis < 0,9 | High | ja |
| ≥ max(0,9; Schwellwert) | Critical | ja |

Invariante (Spec 4b): verdächtig ⇔ High oder Critical.

## 3. Training, Zeitplan, Versionierung

- **Kaltstart:** Solange das Trainingsfenster (`TrainingWindowDays` 28) weniger als `MinTrainingEvents` (10000) Ereignisse enthält, bewertet die Basislinie. Ein neuer Versuch folgt alle 24 Stunden. Ergebnis im Modellstatus: `InsufficientData (n/10000)`.
- **Danach:** Neutraining nach `RetrainingScheduleCron` (Standard sonntags 04:00 Ortszeit) mit den jüngsten bis zu 200000 Ereignissen.
- **Ablage:** `<ModelDirectory>/<Version>/model.zip` und `meta.json` (Profile, Kalibrierung, Metadaten; nur Pseudonyme). Jedes Training legt ein neues Verzeichnis an und trägt in `MlModelMetadata` eine neue aktive Zeile ein (`ModelName = AnomalyDetection`, `Accuracy` = 1 − Alarmquote im Training, `ModelSha256`/`MetaSha256`). Die vorherige Zeile wird deaktiviert.
- **Neustart:** Die Web-App lädt das aktive Modell aus `MlModelMetadata`. Fehlt die Datei, stimmt eine Prüfsumme nicht oder liegt der Pfad außerhalb von `ModelDirectory`, gilt die Basislinie und es wird sofort neu trainiert.

### 3.1 Schutz der Modelle (Sicherheitsbefund)

Ein ML.NET-Modell ist ausführbare Logik: Wer `model.zip` oder `meta.json` austauschen kann, steuert die Bewertung. Deshalb gilt:

- **Verzeichnis-ACL:** Die Web-App legt `ModelDirectory` selbst an, mit derselben Richtlinie wie das Secret-Verzeichnis (`SecretDirectoryPolicy`). Vollzugriff haben nur SYSTEM, Administratoren und die Identität des App-Pools; Besitzer sind die Administratoren, die Vererbung ist aus. Geprüft wird die ganze Pfadkette ab `%ProgramData%` (keine Reparse-Points, keine fremden Schreibrechte). Ein vorhandenes, zu offenes Verzeichnis wird nicht verwendet: kein Training, kein Laden, die Basislinie bewertet weiter.
- **Folge für die Installation:** Das Installationsskript legt das Verzeichnis **nicht** an; die Web-App erledigt das beim ersten Training. Legt ein Skript es doch an, dann nur mit genau dieser ACL. `ModelDirectory` muss unterhalb von `%ProgramData%` liegen (Standard).
- **Prüfsummen:** SHA-256 von `model.zip` und `meta.json` stehen in `MlModelMetadata`. Vor dem Laden werden beide Dateien einmal gelesen, geprüft und aus genau diesen Bytes geladen. Zeilen ohne Prüfsumme werden nie geladen.
- **Pfadprüfung:** `ModelFilePath` muss ein lokaler Pfad unterhalb von `ModelDirectory` sein. UNC-Pfade, relative Pfade und `.`/`..`-Segmente werden abgelehnt.
- Außerhalb von Windows (Mac-Workstation) wird das Verzeichnis mit Modus 0700 angelegt; offene Verzeichnisse und symbolische Links werden abgelehnt.
- **Alte Scores** werden nach einem Neutraining nicht neu berechnet; `ModelVersion` je Zeile zeigt, welches Modell bewertet hat. Alte Scores löscht der Job `usp_PurgeOldScores` (90 Tage).
- **Mehrere Web-App-Instanzen:** nicht vorgesehen. Jede Instanz würde eigenständig trainieren; Bewertungen bleiben durch das idempotente Einfügen korrekt.

### 3.2 Test- und Generatorverkehr ausnehmen (`MlSettings:ExcludedPathSegments`, Issue #83)

Lasttest-, Smoke- und Generatorläufe erzeugen gleichförmige Serien eines Subjekts (im Lab 720 000 Operationen, Smoke-Läufe mit mehreren Tausend Ereignissen in Minuten). Die Basislinie bewertet solche Serien zu Recht als Massenaktivität bzw. Massenlöschung (0,95, „Kritisch“), und beim Training würden sie als „Normalverhalten“ das Modell dominieren. Deshalb lassen sich Pfadsegmente konfigurieren, deren Verkehr ausgenommen ist:

- Ein Ereignis gilt als ausgenommen, wenn ein Verzeichnissegment seines Pfads (ganzes Segment, ohne Groß-/Kleinschreibung) einem Eintrag entspricht, z. B. `["_smoke", "_lasttest"]` für `C:\Shares\folderwatcher\_lasttest\20261204-005615\b0479`. Teilwörter treffen nicht (`_lasttest2` bleibt bewertet).
- Ausgenommene Ereignisse erhalten Score 0 (Low, nicht verdächtig), zählen nicht in die Serienzähler anderer Ereignisse desselben Subjekts und fließen nicht ins Training ein. Der Ausschluss wirkt in der Datenbankabfrage schon vor der Obergrenze `MaxTrainingEvents`, sodass Generatorverkehr das Trainingsfenster nicht füllt.
- Standard: leer (keine Ausnahme). In der Produktion nicht setzen: Ein Angreifer, der unter einem ausgenommenen Ordnernamen arbeitet, bliebe unbewertet. Gedacht für Lab- und Testumgebungen mit eigenem Testordner.
- Bereits geschriebene Bewertungen werden nicht rückwirkend geändert (keine Nachbewertung, siehe 3); die Ausnahme gilt für neue Ereignisse und das nächste Training. Alte Testbewertungen lassen sich im Lab bei Bedarf gezielt aus `FileAuditEventScores` entfernen und werden dann neu bewertet.

## 4. Manuelles Neutraining

Seite „ML“ → „Jetzt neu trainieren“ (nur `FileAuditAdmins`) oder `POST /api/ml/retrain`. Die Anforderung steht im Anwendungs-Audit-Log (`MlRetrainRequested`) und läuft im nächsten Zyklus.

## 5. Schwellwert anpassen

`MlSettings:AnomalyScoreThreshold` (0 bis 1, Standard 0,75) ist über die Einstellungsseite oder die Konfiguration änderbar und wirkt ab dem nächsten Zyklus. Ein niedrigerer Wert markiert mehr Ereignisse, erzeugt aber mehr Fehlalarme. Alle übrigen Schlüssel: `docs/configuration-guide.md`, Abschnitt 3.

## 6. API (Web-Konsole und iPad)

Alle Endpunkte verlangen die Rolle Auditor (`FileAuditAdmins` oder `SecurityAuditors`), Antworten `Cache-Control: no-store`, JSON in camelCase, Zeiten UTC (ISO 8601). Felder werden nur ergänzt, nie umbenannt oder entfernt. Fehler: ProblemDetails (RFC 7807).

| Endpunkt | Antwort |
|---|---|
| `GET /api/ml/summary` | `{ todayCount, suspiciousCount, highRiskCount, serversOnline, byAction: {Aktion: Anzahl}, byRisk: {Low|Medium|High|Critical: Anzahl}, byServer: [{ id, name, eventCount, suspiciousCount }] }`, alles für heute (UTC, Ereigniszeit) |
| `GET /api/ml/trends?hours=1..168` | `[{ hour, total, suspicious, highRisk }]` je Stunde |
| `GET /api/ml/anomaly-timeline?hours=1..168` | `[{ hour, avgScore, maxScore, scored }]` je Stunde, nur bewertete Ereignisse |
| `GET /api/ml/top-risky?limit=1..100` | `[{ filePath, subjectId, score, riskLevel }]` nach Score absteigend |
| `GET /api/ml/top-users?limit=1..100` | `[{ subjectId, count, avgScore }]` Pseudonyme mit verdächtigen Ereignissen |
| `GET /api/ml/model-health` | `{ enabled, scoringMode (Model|Baseline|Disabled), activeModelVersion, modelTrainedOn, modelTrainingEventCount, modelTrainingAlertRate, lastTrainingOn, lastTrainingOutcome, nextRetrainOn, retrainPending, lastScoringRunOn, lastScoredCount, scoredSinceStart, unscoredBacklog, lastError, anomalyScoreThreshold, minTrainingEvents }` |
| `POST /api/ml/retrain` | nur Admin; 202 `{ accepted, alreadyPending }`, 409 bei deaktivierter Bewertung |

Die Ereignisliste (`GET /api/events/display`) und der Live-Feed liefern je Ereignis `anomalyScore` und `riskLevel` aus derselben Tabelle.

## 7. Datenbank und Betrieb

- Rechte: `role_webapp` erhält `INSERT` auf `FileAuditEventScores` (Migration `013-ml-scoring-permission.sql`, auf bestehenden Datenbanken auszuführen). `UPDATE`/`DELETE` auf `FileAuditEvents` bleiben verweigert.
- `ModelDirectory` legt die Web-App selbst mit geschützter ACL an (Abschnitt 3.1); kein manuelles Anlegen nötig. Migration 013 ergänzt außerdem `MlModelMetadata.ModelSha256`/`MetaSha256`.
- Protokolle enthalten nur Fehlertypen, Zähler und Modellversionen, keine Pfade und keine Identitäten.
- Kontrolle: Seite „ML“ → Modellstatus (Modus, Version, Rückstand, letzter Lauf).
