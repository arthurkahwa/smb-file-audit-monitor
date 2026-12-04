import Foundation
import Testing
@testable import FileAuditCore

/// WebSocket-Attrappe: antwortet per Skript auf gesendete Nachrichten, Tests können Server-Nachrichten einspeisen.
actor FakeSocket: WebSocketChannel {
    private(set) var sent: [String] = []
    private(set) var closed = false
    private var inbox: [String] = []
    private var waiting: CheckedContinuation<String, any Error>?
    private var failure: (any Error)?
    private let responder: @Sendable (String) -> [String]

    init(responder: @escaping @Sendable (String) -> [String]) {
        self.responder = responder
    }

    func send(_ text: String) async throws {
        sent.append(text)
        for reply in responder(text) { push(reply) }
    }

    func receive() async throws -> String {
        if !inbox.isEmpty { return inbox.removeFirst() }
        if let failure { throw failure }
        return try await withCheckedThrowingContinuation { waiting = $0 }
    }

    func push(_ text: String) {
        if let waiting {
            self.waiting = nil
            waiting.resume(returning: text)
        } else {
            inbox.append(text)
        }
    }

    func drop(_ error: any Error) {
        failure = error
        if let waiting {
            self.waiting = nil
            waiting.resume(throwing: error)
        }
    }

    func close() async {
        closed = true
        drop(CancellationError())
    }
}

/// Liefert immer denselben Socket und merkt sich URL und Token.
actor FakeSocketFactory: WebSocketFactory {
    let socket: FakeSocket
    private(set) var opened: [(URL, String)] = []

    init(socket: FakeSocket) { self.socket = socket }

    func open(url: URL, token: String) async throws -> any WebSocketChannel {
        opened.append((url, token))
        return socket
    }
}

/// Standard-Server: Handshake bestätigen, jeden Aufruf mit `result` abschließen.
func scriptedServer(result: String = "null") -> @Sendable (String) -> [String] {
    { text in
        if text.contains("\"protocol\"") { return ["{}\u{1e}"] }
        guard let data = text.split(separator: "\u{1e}").first.map({ Data($0.utf8) }),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = object["invocationId"] as? String else { return [] }
        return ["{\"type\":3,\"invocationId\":\"\(id)\",\"result\":\(result)}\u{1e}"]
    }
}

struct HubConnectionTests {
    private let address = try! ServerAddress("https://fa.example.local")
    private let negotiate = #"{"negotiateVersion":1,"connectionId":"c","connectionToken":"ct","availableTransports":[{"transport":"WebSockets","transferFormats":["Text"]}]}"#

    private func makeHub(_ socket: FakeSocket, http: FakeHTTP) -> (HubConnection, FakeSocketFactory) {
        let factory = FakeSocketFactory(socket: socket)
        let hub = HubConnection(address: address, hubPath: "/hubs/audit", http: http, sockets: factory, token: { "jwt" })
        return (hub, factory)
    }

    @Test func startVerhandeltUndSendetHandshake() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/hubs/audit/negotiate", body: negotiate)
        let socket = FakeSocket(responder: scriptedServer())
        let (hub, factory) = makeHub(socket, http: http)

        _ = try await hub.start()

        let negotiateRequest = try #require(await http.requests.first)
        #expect(negotiateRequest.value(forHTTPHeaderField: "Authorization") == "Bearer jwt")
        let opened = try #require(await factory.opened.first)
        #expect(opened.0.absoluteString == "wss://fa.example.local/hubs/audit?id=ct")
        #expect(opened.1 == "jwt")
        #expect(await socket.sent.first == SignalRProtocol.handshakeRequest)
        await hub.stop()
    }

    @Test func negotiate401IstUnauthorized() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/hubs/audit/negotiate", status: 401)
        let (hub, _) = makeHub(FakeSocket(responder: scriptedServer()), http: http)

        await #expect(throws: APIError.unauthorized) { _ = try await hub.start() }
    }

    @Test func ohneWebSocketsKlareFehlermeldung() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/hubs/audit/negotiate",
                      body: #"{"connectionToken":"ct","availableTransports":[{"transport":"LongPolling","transferFormats":["Text"]}]}"#)
        let (hub, _) = makeHub(FakeSocket(responder: scriptedServer()), http: http)

        await #expect(throws: HubError.webSocketsUnavailable) { _ = try await hub.start() }
    }

    @Test func aufrufLiefertErgebnis() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/hubs/audit/negotiate", body: negotiate)
        let socket = FakeSocket(responder: scriptedServer(result: #"{"status":"replayed","events":[],"latestId":12}"#))
        let (hub, _) = makeHub(socket, http: http)
        _ = try await hub.start()

        let data = try #require(try await hub.invoke("Resume", arguments: [Int64(10)]))
        let replay = try JSONDecoder.fileAudit.decode(ReplayResult.self, from: data)

        #expect(replay.latestId == 12)
        let call = try #require(await socket.sent.last)
        #expect(call.contains("\"target\":\"Resume\""))
        await hub.stop()
    }

    @Test func serverfehlerImAufruf() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/hubs/audit/negotiate", body: negotiate)
        let socket = FakeSocket { text in
            if text.contains("\"protocol\"") { return ["{}\u{1e}"] }
            return ["{\"type\":3,\"invocationId\":\"1\",\"error\":\"Ungültige Position.\"}\u{1e}"]
        }
        let (hub, _) = makeHub(socket, http: http)
        _ = try await hub.start()

        await #expect(throws: HubError.invocationFailed("Ungültige Position.")) {
            _ = try await hub.invoke("Resume", arguments: [Int64(-1)])
        }
        await hub.stop()
    }

    @Test func nachrichtenUndVerbindungsabbruchImStrom() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/hubs/audit/negotiate", body: negotiate)
        let socket = FakeSocket(responder: scriptedServer())
        let (hub, _) = makeHub(socket, http: http)
        let stream = try await hub.start()

        await socket.push("{\"type\":6}\u{1e}{\"type\":1,\"target\":\"LedgerVerified\",\"arguments\":[{\"succeeded\":true}]}\u{1e}")
        await socket.drop(URLError(.networkConnectionLost))

        var received: [HubEvent] = []
        for await event in stream { received.append(event) }

        #expect(received.count == 2)
        guard case let .message(target, arguments) = received[0] else { Issue.record("keine Nachricht"); return }
        #expect(target == "LedgerVerified")
        #expect(arguments.count == 1)
        guard case .closed = received[1] else { Issue.record("kein Abbruch"); return }
    }

    @Test func offeneAufrufeScheiternBeimAbbruch() async throws {
        let http = FakeHTTP()
        await http.on("POST", "/hubs/audit/negotiate", body: negotiate)
        let socket = FakeSocket { text in text.contains("\"protocol\"") ? ["{}\u{1e}"] : [] }
        let (hub, _) = makeHub(socket, http: http)
        _ = try await hub.start()

        let pending = Task { try await hub.invoke("SubscribeToAll", arguments: []) }
        try await Task.sleep(for: .milliseconds(50))
        await socket.drop(URLError(.networkConnectionLost))

        await #expect(throws: (any Error).self) { _ = try await pending.value }
    }
}
