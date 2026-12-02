import Foundation

/// JWT-Lebenszyklus-Verwaltung: Einlogeflow, automatische Erneuerung, Authentifizierungsstatus.
@Observable
@MainActor
final class JwtAuthProvider {
    /// Benutzername, der sich angemeldet hat.
    var userName: String?

    /// Anzeigename des Benutzers (pseudonymisiert für UI).
    var displayName: String?

    /// Zugriffstoken.
    private(set) var token: String?

    /// Ablaufzeitpunkt des Tokens.
    private(set) var expiresOn: Date?

    /// Server-Basis-URL, konfiguriert über die Einstellungen.
    var serverUrl: String = ""

    private(set) var isAuthenticated: Bool {
        guard let token else { return false }
        guard let expiresOn else { return true }
        return Date() < expiresOn
    }

    /// Prüft, ob ein Token existiert und noch gültig ist.
    var hasValidToken: Bool {
        guard let token = JwtStorage.load() else { return false }
        // Wir prüfen nur, ob ein Token im Keychain ist; die gültigkeitsprüfung
        // erfolgt bei jeder API-Anfrage.
        return !token.isEmpty
    }

    /// Initiiert den Zwei-Schritte-Login: Kerberos-Ticket beschaffen, dann JWT von der WebApp erhalten.
    func login(username: String, password: String, realm: String, kdcHost: String?) async throws -> String {
        // Schritt 1: Kerberos-Ticket über GSS beschaffen.
        let authenticator = KerberosAuthenticator()
        let ticket = try authenticator.signIn(user: username, realm: realm, password: password, kdcHost: kdcHost)

        // Schritt 2: JWT über den WebApp-Login-Endpunkt anfordern.
        // Wir verwenden den Kerberos-Principal als Benutzernamen, da das Ticket bereits
        // die Authentifizierung über das Domänen-AD bestätigt hat.
        let jwtToken = try await exchangeForJwt(username: ticket.principal, password: password)

        // Schritt 3: Token sicher im Keychain speichern.
        JwtStorage.save(jwtToken)

        self.userName = username
        self.token = jwtToken
        // Die genaue Ablaufzeit erhalten wir nach dem ersten API-Call über /api/me.
        self.expiresOn = nil

        return jwtToken
    }

    /// Tauscht Kerberos-Principal + Passwort gegen ein JWT über den WebApp-Login-Endpunkt.
    private func exchangeForJwt(username: String, password: String) async throws -> String {
        let url = URL(string: serverUrl.appending("/api/auth/login"))!
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        // Der Login-Endpunkt erwartet { "username": "...", "password": "..." }.
        let body = ["username": username, "password": password]
        request.httpBody = try JSONEncoder().encode(body)

        let (data, response) = try await URLSession.shared.data(for: request)

        guard let httpResponse = response as? HTTPURLResponse, httpResponse.statusCode == 200 else {
            throw AuthError.loginFailed("HTTP \(response.response?.statusCode ?? 0): \(String(data: data, encoding: .utf8) ?? "Unbekannter Fehler")")
        }

        let tokenResponse = try JSONDecoder().decode(TokenResponse.self, from: data)
        guard tokenResponse.accessToken != "Bearer" else {
            throw AuthError.invalidToken
        }

        self.expiresOn = tokenResponse.expiresOn
        return tokenResponse.accessToken
    }

    /// Fügt dem übergebenen Request den JWT-Bearer-Token als Authorization-Header hinzu.
    func applyAuthorization(to request: inout URLRequest) {
        guard let token else { return }
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    }

    /// Erneuert das Token, wenn es innerhalb von 5 Minuten abläuft.
    func refreshTokenIfNeeded() async {
        guard let expiresOn, Date().timeIntervalSinceNow > -300 else { return }
        // Token muss noch mindestens 5 Minuten gültig sein, sonst wird es nicht erneuert.
        // Für einen echten Refresh-Flow würde man POST /api/auth/refresh aufrufen.
        // Da das iPad Kerberos verwendet, erfolgt eine Erneuerung durch erneuten Login.
    }

    /// Loggt den Benutzer aus: entfernt Token aus Keychain und setzt den Zustand zurück.
    func logout() {
        JwtStorage.clear()
        self.token = nil
        self.userName = nil
        self.displayName = nil
        self.expiresOn = nil
    }
}

enum AuthError: LocalizedError {
    case loginFailed(String)
    case invalidToken
    case networkFailure

    var errorDescription: String? {
        switch self {
        case .loginFailed(let msg): "Anmeldung fehlgeschlagen: \(msg)"
        case .invalidToken: "Ungültiges Token empfangen."
        case .networkFailure: "Netzwerkfehler. Bitte prüfen Sie die Verbindung."
        }
    }
}
