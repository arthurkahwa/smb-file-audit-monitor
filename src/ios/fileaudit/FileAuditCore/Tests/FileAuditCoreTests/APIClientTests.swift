import Foundation
import Testing
@testable import FileAuditCore

struct APIClientTests {
    private let base = try! ServerAddress("https://fa.example.local")

    @Test func setztBearerUndLiestJson() async throws {
        let http = FakeHTTP()
        await http.on("GET", "/api/me", body: #"{"name":"anna","roles":["SecurityAuditors"]}"#)
        let client = APIClient(address: base, token: "t0k", http: http)

        let me: MeResponse = try await client.get("/api/me")

        #expect(me.name == "anna")
        let request = try #require(await http.requests.first)
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer t0k")
        #expect(request.value(forHTTPHeaderField: "Accept") == "application/json")
    }

    @Test func abfrageparameter() async throws {
        let http = FakeHTTP()
        await http.on("GET", "/api/events", body: #"{"items":[],"nextCursor":null}"#)
        let client = APIClient(address: base, token: "t", http: http)

        let _: EventPage = try await client.get("/api/events", query: [
            URLQueryItem(name: "serverId", value: "2"), URLQueryItem(name: "pageSize", value: "200"),
        ])

        let url = try #require(await http.requests.first?.url)
        #expect(url.query == "serverId=2&pageSize=200")
    }

    @Test func nichtAutorisiertMeldetSichAb() async throws {
        let http = FakeHTTP()
        await http.on("GET", "/api/me", status: 401)
        let flag = Flag()
        let client = APIClient(address: base, token: "t", http: http, onUnauthorized: { await flag.set() })

        await #expect(throws: APIError.unauthorized) {
            let _: MeResponse = try await client.get("/api/me")
        }
        #expect(await flag.value)
    }

    @Test func problemTitelWirdUebernommen() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/api/ledger/verify", status: 503,
                      body: #"{"title":"Die Ledger-Verifikation ist nicht konfiguriert.","status":503}"#)
        let client = APIClient(address: base, token: "t", http: http)

        await #expect(throws: APIError.server(status: 503, message: "Die Ledger-Verifikation ist nicht konfiguriert.")) {
            try await client.send("POST", "/api/ledger/verify")
        }
    }

    @Test func verbotenIstEigenerFehler() async throws {
        let http = FakeHTTP()
        await http.on("PUT", "/api/servers/1", status: 403, body: #"{"title":"Forbidden","status":403}"#)
        let client = APIClient(address: base, token: "t", http: http)

        await #expect(throws: APIError.forbidden) {
            try await client.send("PUT", "/api/servers/1", body: ["isEnabled": false])
        }
        let request = try #require(await http.requests.first)
        #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/json")
        #expect(String(data: request.httpBody ?? Data(), encoding: .utf8) == #"{"isEnabled":false}"#)
    }

    @Test func netzwerkfehlerWirdOffline() async throws {
        let http = FakeHTTP()
        await http.fail(with: URLError(.notConnectedToInternet))
        let client = APIClient(address: base, token: "t", http: http)

        await #expect(throws: APIError.offline) {
            let _: MeResponse = try await client.get("/api/me")
        }
    }
}

actor Flag {
    private(set) var value = false
    func set() { value = true }
}
