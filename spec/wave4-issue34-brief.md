---
name: wave4-issue34-brief
description: iPad JWT-Login und Live-Feed (SignalR)
---

# Issue #34: iPad: JWT-Login und Live-Feed (SignalR)

## Kontext

Solution: `src/windows/SmbFileAuditMonitor.sln`

### Was existiert

- **Kerberos Login Prototype** (`src/ios/ioskerberos/`): 
  - `KerberosAuthenticator.swift` — Kerberos-Ticket-Beschaffung
  - `LoginView.swift`, `LoginViewModel.swift` — Login-Benutzeroberfläche
  - `KerberosLogin.xcodeproj` — Xcode-Projekt
  - Nur ein kleiner Proof-of-Concept, KEIN vollständiges iPad-App-Projekt

- **WebApp Auth** (`src/windows/SmbFileAuditMonitor.WebApp/Auth/`):
  - `ILdapAuthenticator`, `LdapsAuthenticator` — LDAP-Auth über LDAPS
  - `JwtTokenService` — JWT-Token-Erstellung
  - `JwtKeyProvider` — JWT-Signierungsschlüssel
  - `LoginThrottle` — Rate-Limiting für Logins
  - `AuthOptions` — Authentifizierungskonfiguration
  - `RoleClaimsTransformation`, `RoleGroups` — AD-Gruppen-Rollen

- **SignalR Hub** (`WebApp/Events/AuditHub.cs`):
  - `SubscribeToAll()`, `SubscribeToServer(id)`, `SubscribeToShare(id)`
  - `Resume(lastSeenId)` für Gap-Replay
  - `ReceiveAuditEvent(EventDto)` an Clients

- **Events API** (`WebApp/Events/EventsEndpoints.cs`):
  - `GET /api/events?serverId=&shareId=&action=&attribution=&from=&to=&pageSize=&before=`
  - `GET /api/events/lookups`
  - `GET /api/events/display`

### Was fehlt — VOLLSTÄNDIGES iPad-SWiFTUI-PROJEKT (`src/ios/fileaudit/`)

1. **Projektstruktur erstellen**: `src/ios/fileaudit/` (neues Xcode-Projekt)
   - `FileAudit.xcodeproj` für SwiftUI iPad-App
   - App-Zieleinsatz: iPadOS 17+

2. **JWT-Login-Flow**:
   - **Schritt 1**: Kerberos-Login über `KerberosAuthenticator` (bestehender Code aus `ioskerberos`)
   - **Schritt 2**: Kerberos-Ticket an WebApp-JWT-Service senden → JWT-Token erhalten
   - **Schritt 3**: JWT-Token sicher speichern (`Keychain`)
   - **Schritt 4**: JWT-Token in jeder API-Anfrage mitschicken

3. **SignalR-Client-Integration**:
   - `Microsoft.AspNetCore.SignalR.Client` für Swift iPad-App verwenden
   - `connect()` zum Hub (`/hubs/audit`)
   - `subscribeToAll()`, `subscribeToServer(serverId)`, `subscribeToShare(shareId)`
   - `ReceiveAuditEvent(EventDto)` Callback verarbeiten
   - `Resume(lastSeenId)` bei Reconnect nach Gap-Replay
   - Gruppenmanagement: bei Reconnect Gruppen neu abonnieren

4. **Live-Feed-Benutzeroberfläche**:
   - `LiveFeedView`: Ereignisliste mit Echtzeit-Updates
   - Server- und Freigaben-Filter (abwählbar)
   - Ereignisse farbcodiert nach Risiko (theme.css Farben → Swift-Colors)
   - Ungelesene Events visuell hervorgehoben
   - Pull-to-Refresh

5. **Auth-Modelle**:
   - `JwtAuthProvider`: Token-Speicherung, Auto-Renewal
   - `HubConnectionManager`: SignalR-Verwaltung, Reconnect-Logik

## Spec-Constraints

- **SwiftUI** (kein UIKit, keine cross-platform)
- **Swift Charts** (Apple's `Charts` framework) für Visualisierungen
- **SignR-Client**: `Microsoft.AspNetCore.SignalR.Client` auf WebApp-Seite muss CORS für iPad-App erlauben
- **Auth**: JWT über LDAP (nicht Negotiate, da iPad kein Kerberos-Browser-Auth)
- **Keine Klaridentität** in Daten — nur `SubjectId`
- iPad-App muss **offline states** unterstützen (Issue #35, aber Datenstruktur vorab planen)

## Abhängigkeiten

- `src/ios/ioskerberos/KerberosAuthenticator.swift` — Kerberos-Ticket-Beschaffung übernehmen
- WebApp: `JwtTokenService`, `LdapsAuthenticator`
- WebApp SignalR Hub (`AuditHub`) — Endpunkte existieren bereits
