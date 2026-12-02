import Foundation

/// Zweistufen-Authentifizierung: Erst Kerberos-Ticket über GSS, dann JWT von der WebApp.
/// Dies ist der Standard-Login-Flow für das iPad in der Firmendomäne.
@Observable
@MainActor
final class KerberosFirstAuth {
    /// Status des Authentifizierungsprozesses.
    enum Status: Equatable {
        case idle
        case working
        case authenticated(ticket: KerberosTicket)
        case failed(String)
    }

    private(set) var status: Status = .idle
    private let authenticator = KerberosAuthenticator()

    /// Beschafft ein Kerberos-Ticket (TGT) und prüft, ob bereits eines im Cache ist.
    func restoreCachedTicket(user: String, realm: String, kdcHost: String?) async {
        guard case .idle = status else { return }
        if let ticket = await authenticator.existingTicket(user: user, realm: realm, kdcHost: kdcHost) {
            status = .authenticated(ticket: ticket)
        }
    }

    /// Führt einen vollständigen Login durch: Kerberos + JWT.
    func login(username: String, password: String, realm: String, kdcHost: String?) async throws -> KerberosTicket {
        status = .working
        do {
            let ticket = try await authenticator.signIn(user: username, realm: realm, password: password, kdcHost: kdcHost)
            status = .authenticated(ticket: ticket)
            return ticket
        } catch {
            status = .failed(error.localizedDescription)
            throw error
        }
    }

    /// Beendet die Kerberos-Sitzung (TGT zerstören).
    func signOut() async {
        await authenticator.signOut()
        status = .idle
    }
}
