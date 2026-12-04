import Foundation
import Testing
@testable import FileAuditCore

/// Die Web-App nimmt nur den Kontonamen ohne Domäne an (`LdapText.IsValidUserName`).
@MainActor
struct UserNameTests {
    @Test(arguments: ["anna.muster", "a_b-c", "Administrator"])
    func gueltig(name: String) {
        #expect(AuthService.isValidUserName(name))
    }

    @Test(arguments: ["anna@lab.local", #"LAB\anna"#, "", "anna muster", String(repeating: "a", count: 65)])
    func ungueltig(name: String) {
        #expect(!AuthService.isValidUserName(name))
    }

    @Test func domaeneWirdVorDerAnfrageAbgelehnt() async throws {
        let http = FakeHTTP()
        let auth = AuthService(store: MemorySessionStore(), http: http)
        await #expect(throws: AuthError.invalidUserName) {
            try await auth.login(server: "https://fa.example.local", username: "anna@lab.local", password: "p")
        }
        #expect(await http.requests.isEmpty)
    }
}
