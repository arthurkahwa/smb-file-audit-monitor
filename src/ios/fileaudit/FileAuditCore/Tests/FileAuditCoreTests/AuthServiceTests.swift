import Foundation
import Testing
@testable import FileAuditCore

@MainActor
struct AuthServiceTests {
    let clock = TestClock()
    let http = FakeHTTP()
    let store = MemorySessionStore()

    private func service() -> AuthService {
        AuthService(store: store, http: http, now: { [clock] in clock.now })
    }

    private func tokenJSON(_ token: String, validFor seconds: TimeInterval) -> String {
        #"{"token":"\#(token)","expiresOn":"\#(clock.now.addingTimeInterval(seconds).iso)","displayName":"Anna Muster"}"#
    }

    private func session(expiresIn seconds: TimeInterval) throws -> Session {
        Session(address: try ServerAddress("https://fa.example.local"), token: "old", expiresOn: clock.now.addingTimeInterval(seconds),
                userName: "anna", displayName: "Anna", roles: ["SecurityAuditors"])
    }

    @Test func anmeldungSpeichertSitzungMitRollen() async throws {
        await http.on("POST", "/api/auth/login", body: tokenJSON("jwt1", validFor: 8 * 3600))
        await http.on("GET", "/api/me", body: #"{"name":"anna","roles":["FileAuditAdmins","SecurityAuditors"]}"#)
        let auth = service()

        try await auth.login(server: "fa.example.local", username: "anna.muster", password: "geheim")

        let s = try #require(auth.session)
        #expect(s.token == "jwt1")
        #expect(s.address.url.absoluteString == "https://fa.example.local")
        #expect(s.displayName == "Anna Muster")
        #expect(s.userName == "anna.muster")
        #expect(s.isAdmin)
        #expect(store.load() == s)

        let login = try #require(await http.requests.first)
        #expect(login.url?.absoluteString == "https://fa.example.local/api/auth/login")
        let body = try JSONSerialization.jsonObject(with: login.httpBody ?? Data()) as? [String: String]
        #expect(body == ["username": "anna.muster", "password": "geheim"])
        #expect(await http.requests.last?.value(forHTTPHeaderField: "Authorization") == "Bearer jwt1")
    }

    @Test(arguments: [
        (401, AuthError.invalidCredentials),
        (403, AuthError.notPermitted),
        (429, AuthError.throttled),
    ])
    func anmeldefehler(status: Int, expected: AuthError) async throws {
        await http.on("POST", "/api/auth/login", status: status, body: #"{"title":"x","status":\#(status)}"#)
        let auth = service()

        await #expect(throws: expected) {
            try await auth.login(server: "https://fa.example.local", username: "u", password: "p")
        }
        #expect(auth.session == nil)
        #expect(store.load() == nil)
    }

    @Test func ungueltigeServerUrlWirdNichtAngefragt() async throws {
        let auth = service()
        await #expect(throws: AuthError.invalidServer) {
            try await auth.login(server: "http://fa.example.local", username: "u", password: "p")
        }
        #expect(await http.requests.isEmpty)
    }

    @Test func wiederherstellenVerwirftAbgelaufeneSitzung() throws {
        store.save(try session(expiresIn: -1))
        let auth = service()
        auth.restore()
        #expect(auth.session == nil)
        #expect(store.load() == nil)
    }

    @Test func wiederherstellenUebernimmtGueltigeSitzung() throws {
        let s = try session(expiresIn: 3600)
        store.save(s)
        let auth = service()
        auth.restore()
        #expect(auth.session == s)
    }

    @Test func erneuertDreissigMinutenVorAblauf() async throws {
        store.save(try session(expiresIn: 29 * 60))
        await http.on("POST", "/api/auth/refresh", body: tokenJSON("jwt2", validFor: 8 * 3600))
        let auth = service()
        auth.restore()

        await auth.refreshIfNeeded()

        #expect(auth.session?.token == "jwt2")
        #expect(store.load()?.token == "jwt2")
        #expect(await http.requests.first?.value(forHTTPHeaderField: "Authorization") == "Bearer old")
    }

    @Test func erneuertNichtBeiLangerRestlaufzeit() async throws {
        store.save(try session(expiresIn: 31 * 60))
        let auth = service()
        auth.restore()

        await auth.refreshIfNeeded()

        #expect(await http.requests.isEmpty)
        #expect(auth.session?.token == "old")
    }

    @Test func abgelehnteErneuerungMeldetAb() async throws {
        store.save(try session(expiresIn: 60))
        await http.on("POST", "/api/auth/refresh", status: 401)
        let auth = service()
        auth.restore()

        await auth.refreshIfNeeded()

        #expect(auth.session == nil)
        #expect(store.load() == nil)
    }

    @Test func netzwerkfehlerBeiErneuerungBehaeltSitzung() async throws {
        store.save(try session(expiresIn: 60))
        await http.fail(with: URLError(.notConnectedToInternet))
        let auth = service()
        auth.restore()

        await auth.refreshIfNeeded()

        #expect(auth.session?.token == "old")
    }

    @Test func abmeldenWiderruftTokenUndLoescht() async throws {
        store.save(try session(expiresIn: 3600))
        await http.on("POST", "/api/auth/logout", status: 204)
        let auth = service()
        auth.restore()

        await auth.signOut()

        #expect(auth.session == nil)
        #expect(store.load() == nil)
        #expect(await http.paths() == ["POST /api/auth/logout"])
    }

    @Test func client401BeendetSitzung() async throws {
        store.save(try session(expiresIn: 3600))
        await http.on("GET", "/api/me", status: 401)
        let auth = service()
        auth.restore()
        let client = try #require(auth.client())

        await #expect(throws: APIError.unauthorized) {
            let _: MeResponse = try await client.get("/api/me")
        }
        #expect(auth.session == nil)
    }
}
