# ML-Leitfaden

Stand: Die ML-Bibliothek (`SmbFileAuditMonitor.ML`) ist ein Gerüst mit Regeln und Heuristiken. Die ML.NET-Modelle selbst sind noch nicht umgesetzt (im Quelltext als `TODO` vermerkt). Die Web-App und die iPad-App zeigen Bewertungen aus der Tabelle `FileAuditEventScores` an; ein Dienst, der diese Tabelle im laufenden Betrieb füllt, ist im Repository nicht verdrahtet (`AddMlServices` wird nur in der Bibliothek definiert, nicht von Watcher oder Web-App aufgerufen). Ohne Einträge in `FileAuditEventScores` bleiben die ML-Ansichten leer.

## 1. Training und Aktualisierung

- `ModelTrainer` (`IMlModelTrainer`) kennt `TrainAnomalyModelAsync`, `TrainRiskClassifierAsync` und `TrainUserProfilesAsync`. Die erste Iteration legt nur Platzhalter-Modelldateien an (`models/anomaly_detector.zip`, `models/risk_classifier.zip`, `models/user_profiles.zip`) und markiert das Modell als nicht aktiv, Genauigkeit 0.
- `MlSettings:RetrainingScheduleCron` (Standard `0 4 * * 0`) und `MinTrainingEvents` (10000) sind definiert, aber kein Planer wertet sie aus. Ein Training muss deshalb von Hand über den `ModelTrainer` angestoßen werden; ein Bedienpfad dafür gibt es nicht.
- Erstes echtes Training ist erst sinnvoll nach der Umsetzung der ML.NET-Pipelines und mit mindestens `MinTrainingEvents` Ereignissen.

## 2. Bewertungen verstehen

- `AnomalyDetector`: Der Wert (0,0 bis 1,0) ist das Maximum aus einer Abweichung vom Benutzerprofil (neuer Benutzer ohne Profil: 0,2) und einer gewichteten Heuristik aus Tageszeit (20 %), Aktion (30 %) und Dateityp (50 %). „Anomal“ ab `MlSettings:AnomalyScoreThreshold` (0,75).
- `RiskClassifier`: Regelbasiert, vier Stufen `Niedrig`, `Mittel`, `Hoch`, `Kritisch`. Je ein Punkt für Uhrzeit 22 bis 5 Uhr, für die Aktionen `Delete`, `Rename`, `Move` oder `PermissionChange`, für eine sensible Dateierweiterung und für ein sensibles Schlüsselwort im Pfad.
- `UserProfiler`: führt Profile je Benutzer im Speicher (Ereignisse je Stunde, typische Freigaben und Erweiterungen, Anzahl Löschungen).
- Bewertungen sind Hinweise für Prüfer und keine Entscheidungen über Personen (siehe `docs/privacy-guide.md`).
- Web-App: `GET /api/ml/summary`, `/trends`, `/top-risky`, `/top-users` (Rolle `SecurityAuditors`); die Ereignisliste markiert Zeilen oberhalb des Schwellwerts (`GET /api/events/display`). iPad: Ansicht „ML-Insights“.

## 3. Schwellwert anpassen

`MlSettings:AnomalyScoreThreshold` (0 bis 1, Standard 0.75) ist über die Einstellungsseite oder die Konfiguration änderbar. Ein niedrigerer Wert markiert mehr Ereignisse, erzeugt aber mehr Fehlalarme. Die Listen `SensitiveExtensions` und `SensitiveDirectoryKeywords` (`MlSettings`, Standardlisten siehe `docs/configuration-guide.md`) lassen sich nur über die Konfiguration anpassen.

## 4. Manuelles Neutrainieren

Es gibt keinen Befehl und keinen Endpunkt dafür. Voraussetzung wäre ein kleines Hostprogramm oder ein Dienst, der `AddMlServices(settings, workingDir)` einbindet und den `IMlModelTrainer` aufruft. Dieser Punkt ist offen.
