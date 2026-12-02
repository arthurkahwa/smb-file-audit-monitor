import Foundation
import Observation

@MainActor
@Observable
final class LoginViewModel {
    enum State: Equatable {
        case idle
        case working
        case signedIn(KerberosTicket)
        case failed(String)
    }

    /// UserDefaults keys for the last successful sign-in (never the password), so SSO can find the cached TGT.
    private enum Key {
        static let username = "lastUsername"
        static let domain   = "lastDomain"
        static let kdcHost  = "lastKdcHost"
    }

    var username: String
    var domain: String
    var password = ""
    var kdcHost: String   // optional, e.g. "10.0.0.10" or "dc01.lab.local"
    private(set) var state: State = .idle

    private let auth = KerberosAuthenticator()

    init() {
        let defaults = UserDefaults.standard
        username = defaults.string(forKey: Key.username) ?? ""
        domain   = defaults.string(forKey: Key.domain) ?? ""
        kdcHost  = defaults.string(forKey: Key.kdcHost) ?? ""
    }

    var isWorking: Bool { state == .working }

    var canSubmit: Bool {
        !username.trimmingCharacters(in: .whitespaces).isEmpty &&
        !domain.trimmingCharacters(in: .whitespaces).isEmpty &&
        !password.isEmpty && !isWorking
    }

    /// SSO: reuse a cached TGT if one is still valid.
    /// Skipped until a user and realm are known, so the first GSS call happens after the KDC config is in place.
    func restore() async {
        guard case .idle = state,
              !username.trimmingCharacters(in: .whitespaces).isEmpty,
              !domain.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        if let ticket = await auth.existingTicket(user: username, realm: domain, kdcHost: kdcHost) {
            state = .signedIn(ticket)
        }
    }

    func signIn() async {
        guard canSubmit else { return }
        state = .working
        do {
            let ticket = try await auth.signIn(user: username, realm: domain,
                                               password: password, kdcHost: kdcHost)
            password = ""
            remember()
            state = .signedIn(ticket)
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    func signOut() async {
        await auth.signOut()
        password = ""
        state = .idle
    }

    private func remember() {
        let defaults = UserDefaults.standard
        defaults.set(username, forKey: Key.username)
        defaults.set(domain, forKey: Key.domain)
        defaults.set(kdcHost, forKey: Key.kdcHost)
    }
}
