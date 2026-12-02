# iPad-App-Leitfaden

Projekt: `src/ios/fileaudit/FileAudit.xcodeproj` (SwiftUI, Swift 6, iPadOS 17+, nur iPad, Bundle-ID `local.lab.FileAudit`). Daneben liegt `src/ios/ioskerberos` (Kerberos-Anmelde-Prototyp, eigene `README.md`, XcodeGen über `project.yml`).

## 1. Aus dem Quellcode bauen

1. Projekt in Xcode öffnen, Ziel `FileAudit`, ein eigenes Team und ein Signing-Profil eintragen (im Projekt ist kein Team hinterlegt).
2. Zielgerät: iPad ab iPadOS 17 oder Simulator.
3. Die App enthält fünf Tabs: Live-Feed, Server (mit Freigaben), Ereignisprotokoll, Sicherheit (Ledger-Status, Prüfung, Manipulationsalarm) und ML-Insights.
4. Offline: `NetworkMonitor` und `OfflineBanner` zeigen bei fehlender Verbindung einen Hinweis; `OfflineCache` ist für zuletzt geladene Daten vorgesehen.

Bauen und Tests über Xcode sind in dieser Dokumentation nicht erprobt worden.

## 2. Server-URL

Die App spricht die Web-App über `serverUrl` an (Anmeldung `POST /api/auth/login`, Hub `/hubs/audit`, REST unter `/api/...`). Im Quellcode ist `serverUrl` in `JwtAuthProvider` und `HubConnectionManager` mit einem leeren Wert vorbelegt und wird an keiner Stelle gesetzt, und die Anmeldemaske hat kein Feld dafür. Eine funktionsfähige Server-URL-Konfiguration fehlt damit noch; bis dahin muss der Wert im Quelltext gesetzt werden (z. B. `https://<web-app-host>`, Beispiel im Code: `https://fileaudit.ap-architekten.local`). Das ist als offener Punkt zu behandeln.

## 3. Verteilung

Möglich sind MDM (Enterprise), TestFlight oder Ad Hoc; das Projekt enthält dafür keine Konfiguration. Zu entscheiden sind: Apple-Developer-Programm bzw. Enterprise-Programm, Provisioning, Verteilweg. Verbindungen laufen über HTTPS; ein selbstsigniertes Zertifikat der Web-App muss auf dem Gerät als vertrauenswürdig installiert sein.

## 4. Anmeldung

- Die Anmeldemaske fragt Benutzername, Kennwort, Realm (Vorgabe `LAB.LOCAL`) und optional den KDC-Host. Leer bedeutet DNS-SRV-Suche (`_kerberos._tcp.<Realm>`); für `*.local`-Domänen den Domänencontroller angeben.
- Die App besorgt über GSS ein Kerberos-Ticket (`KerberosAuthenticator`) und tauscht danach Principal und Kennwort an der Web-App gegen ein JWT (`POST /api/auth/login`; Gültigkeit `Auth:Jwt:LifetimeMinutes`, Standard 480). Die Web-App prüft das Kennwort selbst per LDAPS. Eine Erneuerung über `POST /api/auth/refresh` ruft die App nicht auf; bei Ablauf ist ein neuer Login nötig.
- Netzwerk: Das Gerät muss den Domänencontroller auf Port 88 (Kerberos) und die Web-App per HTTPS erreichen; die Web-App selbst spricht LDAPS (Port 636) mit dem Domänencontroller. Im Prototyp `ioskerberos` ist dafür `NSLocalNetworkUsageDescription` gesetzt; in `FileAudit` ist das nicht geprüft.
- Rollen kommen aus den AD-Gruppen (`FileAuditAdmins`, `SecurityAuditors`); ohne Mitgliedschaft in einer der beiden Gruppen sind die Datenabfragen nicht erlaubt.
- Das Token liegt im Keychain (`JwtStorage`), nie in `UserDefaults` oder Dateien.
