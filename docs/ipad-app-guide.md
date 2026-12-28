# iPad-App-Leitfaden

Projekt: `src/ios/fileaudit/FileAudit.xcodeproj` (SwiftUI, Swift 6, iPadOS 17+, nur iPad, Bundle-ID `local.lab.FileAudit`). Daneben liegt `src/ios/ioskerberos` (Kerberos-Anmelde-Prototyp, eigene `README.md`, XcodeGen über `project.yml`).

## 1. Aus dem Quellcode bauen

Aufbau:

- `src/ios/fileaudit/project.yml` ist die Quelle der Wahrheit für `FileAudit.xcodeproj` (XcodeGen). Nach Änderungen `xcodegen generate` im Ordner `src/ios/fileaudit` ausführen und das erzeugte Projekt mit einchecken; das Projekt nie von Hand bearbeiten (die frühere, handgeschriebene `project.pbxproj` war keine gültige Property-List, Issue #59).
- `FileAuditCore/` ist ein lokales Swift-Paket mit der gesamten plattformneutralen Logik (Modelle, Netzwerk, Anmeldung, SignalR, Farbsemantik). Es baut auch für macOS, damit die Tests mit `swift test` ohne iOS-Simulator laufen.
- `FileAudit/` enthält nur die SwiftUI-Oberfläche.

Prüfen:

```bash
src/ios/fileaudit/test.sh            # Kern-Tests (swift test) + App-Build für das iOS-Simulator-SDK
src/ios/fileaudit/test.sh <UDID>     # zusätzlich Kern-Tests auf einem iPad-Simulator
```

Die GitLab-CI baut die iPad-App nicht (Linux-Runner); `test.sh` ist vor jedem Merge lokal auf dem Mac auszuführen.

In Xcode: Projekt öffnen, Ziel `FileAudit`, eigenes Team und Signing-Profil eintragen (im Projekt ist kein Team hinterlegt), Zielgerät iPad ab iPadOS 17 oder Simulator.

## 2. Server-URL (Lab und Produktion mit demselben Build)

Die Server-URL ist die einzige Angabe, die zwischen Lab und Produktion wechselt. Es gibt keinen fest eingebauten Host.

- Anmeldemaske: Feld „Server-URL“ (z. B. `https://<web-app-host>` oder mit Basispfad `https://<host>/<pfad>`). Ohne Schema wird `https://` ergänzt; `http://` wird abgelehnt, weil Kennwort und Token über diese Verbindung gehen. Nach erfolgreicher Anmeldung wird die URL in `UserDefaults` gemerkt.
- MDM: Ist per Managed App Configuration der Schlüssel `ServerUrl` gesetzt, hat er Vorrang und das Feld ist gesperrt. Damit lässt sich die Produktions-URL zentral ausrollen, ohne die App zu ändern.
- Wechsel Lab ↔ Produktion: unter „Einstellungen“ abmelden und mit der anderen URL anmelden.
- Endpunkte relativ zur URL: `POST /api/auth/login`, `/api/auth/refresh`, `/api/auth/logout`, `GET /api/me`, REST unter `/api/...`, Hub `/hubs/audit`.

## 3. Verteilung

Möglich sind MDM (Enterprise), TestFlight oder Ad Hoc; das Projekt enthält dafür keine Konfiguration. Zu entscheiden sind: Apple-Developer-Programm bzw. Enterprise-Programm, Provisioning, Verteilweg. Verbindungen laufen ausschließlich über HTTPS mit der normalen Zertifikatsprüfung des Systems (keine Ausnahme im Code): Das Stammzertifikat der Zertifizierungsstelle, die das Zertifikat der Web-App ausgestellt hat, muss auf dem Gerät installiert und unter „Einstellungen > Allgemein > Info > Zertifikatsvertrauenseinstellungen“ als vertrauenswürdig aktiviert sein (per MDM-Profil verteilbar).

## 4. Anmeldung

- Die Anmeldemaske fragt Server-URL, Kontoname und Kennwort; „Benutzernamen merken“ speichert nur den Namen, nie das Kennwort. Die Web-App akzeptiert nur den Kontonamen ohne Domäne (`sAMAccountName`-Zeichen: Buchstaben, Ziffern, `.`, `_`, `-`; die Domäne ergänzt sie selbst). Eingaben mit `@` oder `\` weist die App vor dem Senden mit einem Hinweis ab.
- Die App sendet Benutzername und Kennwort an `POST /api/auth/login`; die Web-App prüft per LDAPS gegen das AD und gibt ein JWT aus (Gültigkeit `Auth:Jwt:LifetimeMinutes`). Danach liest die App die Rollen über `GET /api/me`.
- Erneuerung: 30 Minuten vor Ablauf ruft die App `POST /api/auth/refresh` auf (Prüfung minütlich). Lehnt der Server ab (401), etwa weil die Sitzungshöchstdauer erreicht oder die Gruppenmitgliedschaft entzogen ist, oder liefert irgendeine Anfrage 401, wird die Sitzung beendet und die Anmeldemaske erscheint.
- Abmelden widerruft das Token serverseitig (`POST /api/auth/logout`) und löscht es lokal.
- Rollen kommen aus den AD-Gruppen (`FileAuditAdmins`, `SecurityAuditors`); ohne Mitgliedschaft in einer der beiden Gruppen lehnt die Web-App die Anmeldung ab (403, Meldung „Keine Berechtigung“).
- Sitzung (Token, Ablauf, Anzeigename, Rollen) liegt im Keychain (`KeychainSessionStore`, nur dieses Gerät, nicht im Backup), nie in `UserDefaults` oder Dateien.
- Netzwerk: Das Gerät braucht nur HTTPS zur Web-App; die Web-App spricht LDAPS (Port 636) mit dem Domänencontroller.

## 5. Live-Feed

- Eigene, schlanke Umsetzung des SignalR-JSON-Protokolls über WebSockets (`HubConnection`): `POST /hubs/audit/negotiate?negotiateVersion=1`, danach `wss://…/hubs/audit?id=…`. Das Token geht im `Authorization`-Header, nicht im Query-String. Keep-Alive-Ping alle 15 s, Verbindung gilt nach 30 s ohne Nachricht als tot.
- Voraussetzung auf dem Server: IIS-Feature „WebSocket-Protokoll“ (`Web-WebSockets`). Fehlt es, meldet die App „Der Server bietet keine WebSockets an“.
- Ablauf je Verbindung: neueste 200 Ereignisse per `GET /api/events` (nur beim ersten Start), dann `SubscribeToAll` und `Resume(lastSeenId)`. Antwortet der Hub mit `refetch`, lädt die App neu. Duplikate werden über die Ledger-Id verworfen. So gehen bei Netzabbrüchen keine Ereignisse verloren.
- Reconnect automatisch mit Wartezeiten 0, 2, 10, 30 s (danach alle 30 s); die LIVE-Anzeige zeigt `LIVE`, `VERBINDE` oder `GETRENNT`.
- Filter: Server, Freigabe (abhängig vom Server), Aktion, Risiko (alle / verdächtig / hohes Risiko). Die Filter wirken auf den Puffer der letzten 200 Ereignisse.
- Farbsemantik wie in der Web-Konsole (Spec 4b): Aktion Create = Akzent, Update = Sky, Delete = Rot, Rename = Amber; Risiko Low = Slate, Medium = Amber, High/Critical = Rot (Critical pulsiert); linker Zeilenrand = Risiko. Hell/Dunkel folgt dem System.

## 6. Ansichten

Seitenleiste (`NavigationSplitView`, Split View/Stage Manager): Live-Feed, Server, Freigaben, ML-Insights, Ereignisprotokoll, Sicherheit, Einstellungen. Oben links das Ledger-Schild (Akzent = in Ordnung, Rot = Alarm), oben rechts die LIVE-Anzeige.

- Server (`GET /api/servers`, alle 30 s im Hintergrund): Zustand Online (Akzent), Offline (Rot), Deaktiviert (Slate), Herzschlag, Version, Freigaben, letzter Abgleich, Audit-Warnungen. Ist ein Server offline, erscheint oben eine rote Leiste. Administratoren (de)aktivieren per Wischen (`PUT /api/servers/{id}`). Tippen öffnet die Freigaben des Servers.
- Freigaben (`GET /api/shares`): nach Server gruppiert, mit Audit-Status, „abgedeckt bis“ und Lese-Audit. Administratoren: Wischen zum (De)aktivieren, Tippen zum Bearbeiten (Anzeigename, Überwachung, Lese-Audit; `PUT /api/shares/{id}`). Neue Freigaben werden in der Web-Konsole angelegt; die Web-App bietet dafür keinen API-Endpunkt.
- Ereignisprotokoll (`GET /api/events`): Filter Server, Freigabe, Aktion, Zuordnung, Zeitraum; seitenweise über den Keyset-Cursor („Weitere laden“). Der Anomalie-Score ist nach Risiko eingefärbt, die Schwelle kommt aus `GET /api/events/display`.
- ML-Insights (Swift Charts, keine Fremdbibliotheken): Kennzahlkarten, Ereignisvolumen 24 h / 48 h / 7 Tage mit verdächtigen und Hochrisiko-Punkten (Auswahl per Tippen), Risikoverteilung (Ring), Aktionen, Server (Ereignisse/verdächtig), auffälligste Benutzer (Klarnamen, mit Schwellenlinie), Dateien mit höchstem Risiko. Quellen: `/api/ml/summary`, `/trends?hours=`, `/top-risky?limit=10`, `/top-users?limit=10`.
- Sicherheit: Ledger-Status (`GET /api/ledger/status`), „Ledger jetzt prüfen“ nur für Administratoren (`POST /api/ledger/verify`), Prüfhistorie (`GET /api/ledger/history`), Dead-Letter-Zähler (`GET /api/deadletters`).
- Manipulationsalarm: Meldet der Hub `LedgerTamperAlert`, erscheint sofort ein Vollbild-Alarm über jeder Ansicht, bis er bestätigt wird.

## 7. Offline

- Hinweisleisten oben: „Offline“ (Gerät ohne Netz; angezeigt wird der zuletzt geladene Stand), „Live-Verbindung unterbrochen“ (Hub getrennt, neuer Versuch läuft), „Dateiserver offline“.
- Kehrt das Netz zurück oder kommt die App in den Vordergrund, verbindet sich der Live-Feed sofort neu und holt Verpasstes per `Resume` nach.
- Offline-Speicher (`OfflineCache`): letzter Live-Puffer (200 Ereignisse), Auswahllisten, Server, ML-Übersicht, Ledger-Status als JSON in „Application Support“, Dateischutz `complete` (nur bei entsperrtem Gerät lesbar), nicht im Backup. Ansichten zeigen bei Fehlern den gespeicherten Stand mit „Offline-Stand vom …“.
- Der Speicher gehört genau einem Benutzer an genau einer Web-App: Bei anderem Benutzer oder anderer Server-URL wird er vor der Nutzung gelöscht, und jedes Sitzungsende (Abmelden, Ablauf, Widerruf) löscht ihn vollständig (DSGVO: keine Audit-Daten eines früheren Benutzers auf dem Gerät).
- Laufende Abrufe können den Speicher nach dem Sitzungsende nicht wieder befüllen: Jede Anmeldung und jedes Sitzungsende erhöht eine Sitzungsgeneration (`AuthService.generation`); Ergebnisse, deren Abruf in einer älteren Generation begann, werden verworfen (`fetchForCurrentSession`). Zusätzlich speichert `OfflineCache` nichts, solange kein Besitzer übernommen ist.

## 8. Entscheidungen

- Anmeldung nur über `POST /api/auth/login` (JWT nach LDAPS-Prüfung in der Web-App), wie in Spec Component 5 beschrieben. Der frühere vorgeschaltete Kerberos-Schritt (GSS-Ticket vor dem Login) entfällt: Er prüfte dasselbe Kennwort ein zweites Mal, verlangte Port 88 zum DC vom Gerät aus und funktionierte bei `*.local`-Domänen nur mit manuell eingetragenem KDC. Der Kerberos-Prototyp bleibt unter `src/ios/ioskerberos`.
- Kein SignalR-Paket von Drittanbietern (abweichend von der Abhängigkeitsliste der Spec): Die App kommt ohne externe Pakete aus (on-prem, keine Paketquelle nötig), bleibt unter Swift-6-Strict-Concurrency kompilierbar und ist vollständig testbar. Unterstützt wird nur der WebSocket-Transport.
- Die gesamte Logik liegt im Paket `FileAuditCore` und ist mit Swift Testing abgedeckt; die SwiftUI-Schicht enthält keine Geschäftslogik.
- Offline-Speicher als JSON-Dateien statt SwiftData (Spec nennt SwiftData): einfache, testbare Ablage mit expliziter Löschung je Sitzung; die Daten sind nur ein Zwischenstand, keine Quelle der Wahrheit.
- Lab-Ende-zu-Ende-Test: `FILEAUDIT_LAB_URL`, `FILEAUDIT_LAB_USER`, `FILEAUDIT_LAB_PASSWORD` (optional `FILEAUDIT_LAB_CA` = Pfad zur Lab-Stamm-CA bzw. zum Serverzertifikat, `FILEAUDIT_LAB_PROXY` = `host:port` eines HTTPS-CONNECT-Proxys für Rechner ohne Lab-DNS) setzen und `swift test --filter LabIntegrationTests` im Ordner `FileAuditCore` ausführen. Ohne die Variablen wird der Test übersprungen.

## Klarnamen (Nutzerentscheidung 2026-12-04, Issue #85)

Ereignisprotokoll, Live-Feed, Detailansicht und ML-Insights zeigen den Klarnamen des Benutzers (Anzeigename, sonst `DOMÄNE\Konto`) statt „Subjekt <n>“. Der Server löst den Namen beim Lesen auf und liefert ihn als `subjectName` in REST-Antworten und SignalR-Nutzlasten; die App schlägt nichts selbst nach. Geschredderte oder unbekannte Subjekte erscheinen als „gelöschte Identität“; liefert ein älterer Server keinen Namen, bleibt die Anzeige „Subjekt <n>“. Der Benutzerfilter im Ereignisprotokoll lädt seine Namensliste über `GET /api/events/subjects` (nicht im Offline-Speicher).

Folgen für die Geräte: Der Offline-Speicher enthält jetzt Klarnamen. Er bleibt an Server und Benutzer gebunden, mit Dateischutz und ohne Backup, und wird bei jedem Sitzungsende gelöscht (siehe oben). Das iPad zeigt damit die namentliche Aktivität einzelner Beschäftigter; Geräteschutz (Code, MDM) ist Pflicht. Die namentliche Mitarbeiterüberwachung braucht vor Produktivbetrieb Betriebsrat bzw. Personalvertretung und eine DPIA (`docs/privacy-guide.md`, 1a).
