import Foundation
import Testing
@testable import KerberosLogin

extension Tag {
    /// Talks to the live lab realm.
    @Tag static var realm: Self
}

/// Lab realm credentials, read from `.maestro/credentials.js` (gitignored), the same file the Maestro UI test loads.
/// The simulator shares the Mac's file system, so the file is found next to this source file.
enum LabRealm {
    private static let fields: [String: String] = {
        let url = URL(filePath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: ".maestro/credentials.js")
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [:] }
        // Lines look like `user: 'arthur',`
        let pairs = text.matches(of: /(\w+)\s*:\s*'([^']*)'/).map { (String($0.1), String($0.2)) }
        return Dictionary(pairs, uniquingKeysWith: { _, last in last })
    }()

    static let user     = fields["user"] ?? ""
    static let realm    = fields["realm"] ?? ""
    static let password = fields["password"] ?? ""
    static let kdcHost  = fields["kdc"].flatMap { $0.isEmpty ? nil : $0 }   // nil = DNS SRV discovery

    static var isConfigured: Bool { !user.isEmpty && !realm.isEmpty && !password.isEmpty }
}

/// Live login tests against the lab Active Directory realm.
/// All tests share the process-wide GSS credential cache and krb5.conf, so the suite is serialized.
/// Needs user, realm and password in `.maestro/credentials.js` (plus `kdc` for *.local realms) and a DC reachable on port 88.
@Suite(.serialized, .tags(.realm), .timeLimit(.minutes(1)),
       .enabled(if: LabRealm.isConfigured, "user / realm / password missing in .maestro/credentials.js"))
struct RealmLoginTests {
    let user = LabRealm.user
    let realm = LabRealm.realm
    let kdc = LabRealm.kdcHost
    let expectedPrincipal = "\(LabRealm.user)@\(LabRealm.realm.uppercased())"

    @Test func validPasswordReturnsTicketForPrincipal() async throws {
        let auth = KerberosAuthenticator()
        let ticket = try await auth.signIn(user: user, realm: realm, password: LabRealm.password, kdcHost: kdc)
        await auth.signOut()

        #expect(ticket.principal == expectedPrincipal)
        #expect(ticket.expiresAt > .now)
    }

    @Test func realmIsNormalizedToUppercase() async throws {
        let auth = KerberosAuthenticator()
        let ticket = try await auth.signIn(user: " \(user) ", realm: realm.lowercased(), password: LabRealm.password, kdcHost: kdc)
        await auth.signOut()

        #expect(ticket.principal == expectedPrincipal)
    }

    @Test func cachedTicketIsReusedForSSO() async throws {
        let auth = KerberosAuthenticator()
        _ = try await auth.signIn(user: user, realm: realm, password: LabRealm.password, kdcHost: kdc)

        let lookup = KerberosAuthenticator()
        let cached = await lookup.existingTicket(user: user, realm: realm, kdcHost: kdc)
        await lookup.signOut()

        let ticket = try #require(cached)
        #expect(ticket.principal == expectedPrincipal)
        #expect(ticket.expiresAt > .now)
    }

    @Test func signOutRemovesCachedTicket() async throws {
        let auth = KerberosAuthenticator()
        _ = try await auth.signIn(user: user, realm: realm, password: LabRealm.password, kdcHost: kdc)
        await auth.signOut()

        let cached = await KerberosAuthenticator().existingTicket(user: user, realm: realm, kdcHost: kdc)
        #expect(cached == nil)
    }

    /// One wrong-password attempt per run, to stay clear of the AD lockout threshold.
    @Test(arguments: [
        (LabRealm.user, "wrong-password"),
        ("no-such-user-\(UUID().uuidString.prefix(8))", LabRealm.password),
    ])
    func invalidCredentialsAreRejected(user: String, password: String) async {
        let auth = KerberosAuthenticator()
        let error = await #expect(throws: KerberosError.self) {
            try await auth.signIn(user: user, realm: realm, password: password, kdcHost: kdc)
        }

        guard case .acquireFailed(let message)? = error else {
            Issue.record("Expected .acquireFailed, got \(String(describing: error))")
            return
        }
        // The KDC must have answered and rejected the credentials, not been unreachable.
        #expect(message.contains("unable to reach any KDC") == false)
    }

    @MainActor
    @Test func viewModelSignsInAndOut() async {
        let model = LoginViewModel()
        model.username = user
        model.domain = realm
        model.password = LabRealm.password
        model.kdcHost = kdc ?? ""
        await model.signIn()

        guard case .signedIn(let ticket) = model.state else {
            Issue.record("Expected .signedIn, got \(model.state)")
            await model.signOut()
            return
        }
        #expect(ticket.principal == expectedPrincipal)
        #expect(model.password.isEmpty)

        await model.signOut()
        #expect(model.state == .idle)
        #expect(model.password.isEmpty)
    }
}
