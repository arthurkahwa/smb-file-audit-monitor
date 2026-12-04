import Foundation
import Observation

/// Angemeldete Sitzung. Liegt ausschließlich im Keychain (nie in UserDefaults oder Dateien).
public struct Session: Codable, Sendable, Equatable {
    public var address: ServerAddress
    public var token: String
    public var expiresOn: Date
    public var userName: String
    public var displayName: String
    public var roles: [String]

    public init(address: ServerAddress, token: String, expiresOn: Date, userName: String, displayName: String, roles: [String]) {
        self.address = address
        self.token = token
        self.expiresOn = expiresOn
        self.userName = userName
        self.displayName = displayName
        self.roles = roles
    }

    /// Administratoren dürfen Server/Freigaben ändern und die Ledger-Prüfung anstoßen.
    public var isAdmin: Bool { roles.contains(Roles.admin) }
}

/// Speicher der Sitzung (App: Keychain).
public protocol SessionStore: Sendable {
    func load() -> Session?
    func save(_ session: Session)
    func clear()
}

/// Fehler der Anmeldung mit deutschen Meldungen.
public enum AuthError: Error, Equatable, LocalizedError {
    case invalidServer
    case invalidUserName
    case invalidCredentials
    case notPermitted
    case throttled
    case offline
    case server(String)

    public var errorDescription: String? {
        switch self {
        case .invalidServer: "Bitte eine gültige HTTPS-Adresse der Web-App angeben."
        case .invalidUserName: "Bitte nur den Kontonamen ohne Domäne eingeben (z. B. „anna.muster“, nicht „anna.muster@domäne“ oder „DOMÄNE\\anna.muster“)."
        case .invalidCredentials: "Anmeldung fehlgeschlagen. Benutzername oder Kennwort ist falsch."
        case .notPermitted: "Keine Berechtigung: Das Konto ist weder in FileAuditAdmins noch in SecurityAuditors."
        case .throttled: "Zu viele Fehlversuche. Bitte später erneut versuchen."
        case .offline: "Der Server ist nicht erreichbar. Adresse, Netzwerk und Zertifikat prüfen."
        case let .server(message): message
        }
    }
}

/// JWT-Lebenszyklus: Anmeldung (LDAPS-Prüfung serverseitig), Erneuerung 30 Minuten vor Ablauf, Abmeldung.
@MainActor
@Observable
public final class AuthService {
    /// Vorlauf der Erneuerung vor Ablauf (Spec Component 5: 30 Minuten).
    public static let refreshLead: TimeInterval = 30 * 60

    public private(set) var session: Session?
    /// Wechselt bei jeder Anmeldung und jedem Sitzungsende; Ergebnisse älterer Generationen werden verworfen.
    public private(set) var generation = 0

    @ObservationIgnored private let store: any SessionStore
    @ObservationIgnored private let http: any HTTPTransport
    @ObservationIgnored private let now: @Sendable () -> Date

    public init(store: any SessionStore, http: any HTTPTransport, now: @escaping @Sendable () -> Date = { Date() }) {
        self.store = store
        self.http = http
        self.now = now
    }

    /// Übernimmt eine gespeicherte, noch gültige Sitzung.
    public func restore() {
        guard let saved = store.load() else { return }
        if saved.expiresOn > now() {
            session = saved
        } else {
            store.clear()
        }
    }

    /// Kontoname wie von der Web-App verlangt (`LdapText.IsValidUserName`): 1–64 Zeichen, ASCII-Buchstaben,
    /// Ziffern, Punkt, Unterstrich, Bindestrich – also ohne Domäne. Die Domäne ergänzt die Web-App selbst.
    public nonisolated static func isValidUserName(_ name: String) -> Bool {
        !name.isEmpty && name.count <= 64
            && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "_" || $0 == "-") }
    }

    /// Anmeldung mit Kontoname (ohne Domäne, wird nicht zerlegt) und Kennwort.
    public func login(server: String, username: String, password: String) async throws(AuthError) {
        let address: ServerAddress
        do { address = try ServerAddress(server) } catch { throw .invalidServer }
        guard Self.isValidUserName(username) else { throw .invalidUserName }

        let anonymous = APIClient(address: address, token: nil, http: http)
        let token: TokenResponse
        do {
            token = try await anonymous.post("/api/auth/login", body: ["username": username, "password": password])
        } catch let error as APIError {
            throw Self.map(error)
        } catch {
            throw .offline
        }

        let me: MeResponse
        do {
            me = try await APIClient(address: address, token: token.token, http: http).get("/api/me")
        } catch let error as APIError {
            throw Self.map(error)
        } catch {
            throw .offline
        }

        let newSession = Session(address: address, token: token.token, expiresOn: token.expiresOn,
                                 userName: username, displayName: token.displayName, roles: me.roles)
        store.save(newSession)
        session = newSession
        generation &+= 1
    }

    /// Erneuert das Token, wenn es in weniger als 30 Minuten abläuft. 401 beendet die Sitzung, Netzfehler nicht.
    public func refreshIfNeeded() async {
        guard let current = session else { return }
        if current.expiresOn <= now() {
            endSession()
            return
        }
        guard current.expiresOn.timeIntervalSince(now()) <= Self.refreshLead else { return }

        do {
            let client = APIClient(address: current.address, token: current.token, http: http)
            let token: TokenResponse = try await client.post("/api/auth/refresh")
            guard session?.token == current.token else { return }
            var updated = current
            updated.token = token.token
            updated.expiresOn = token.expiresOn
            updated.displayName = token.displayName
            store.save(updated)
            session = updated
        } catch APIError.unauthorized {
            endSession()
        } catch {
            // Offline: später erneut versuchen, die Sitzung bleibt bis zum Ablauf gültig.
        }
    }

    /// Abmelden: Token serverseitig widerrufen (best effort) und lokal löschen.
    public func signOut() async {
        guard let current = session else { return }
        endSession()
        let client = APIClient(address: current.address, token: current.token, http: http)
        try? await client.send("POST", "/api/auth/logout")
    }

    /// Reaktion auf 401 einer beliebigen Anfrage: Sitzung beenden, zurück zur Anmeldung.
    public func handleUnauthorized() {
        endSession()
    }

    /// REST-Client der aktuellen Sitzung; 401 beendet die Sitzung.
    public func client() -> APIClient? {
        guard let session else { return nil }
        return APIClient(address: session.address, token: session.token, http: http,
                         onUnauthorized: { [weak self] in await self?.handleUnauthorized() })
    }

    /// Aktuelles Token (für den Hub, der bei jedem Verbindungsaufbau das neueste Token benötigt).
    public var currentToken: String? { session?.token }

    private func endSession() {
        store.clear()
        session = nil
        generation &+= 1
    }

    /// Führt einen Abruf für die aktuelle Sitzung aus. Endet oder wechselt die Sitzung währenddessen,
    /// liefert er `nil` – der Aufrufer schreibt dann weder Zustand noch Offline-Speicher.
    public func fetchForCurrentSession<T: Sendable>(_ fetch: @Sendable (APIClient) async throws -> T) async throws -> T? {
        guard let client = client() else { return nil }
        let started = generation
        let value = try await fetch(client)
        return generation == started && session != nil ? value : nil
    }

    private static func map(_ error: APIError) -> AuthError {
        switch error {
        case .unauthorized: .invalidCredentials
        case .forbidden: .notPermitted
        case .offline: .offline
        case .server(429, _): .throttled
        case let .server(_, message): .server(message.isEmpty ? "Anmeldung fehlgeschlagen." : message)
        case .invalidResponse: .server("Unerwartete Antwort des Servers.")
        }
    }
}
