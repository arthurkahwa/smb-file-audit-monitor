import Foundation

/// Live-Quelle über den SignalR-Hub `/hubs/audit` der Web-App.
public actor HubAuditFeed: AuditFeed {
    public static let hubPath = "/hubs/audit"

    private let makeConnection: @Sendable () -> HubConnection
    private var connection: HubConnection?

    public init(address: ServerAddress, http: any HTTPTransport, sockets: any WebSocketFactory,
                token: @escaping @Sendable () async -> String?) {
        makeConnection = {
            HubConnection(address: address, hubPath: Self.hubPath, http: http, sockets: sockets, token: token)
        }
    }

    public func connect() async throws -> AsyncStream<FeedSignal> {
        await connection?.stop()
        let connection = makeConnection()
        self.connection = connection
        let events = try await connection.start()
        return AsyncStream { continuation in
            let task = Task {
                for await event in events {
                    switch event {
                    case let .message(target, arguments):
                        if let signal = Self.signal(target: target, arguments: arguments) { continuation.yield(signal) }
                    case let .closed(error):
                        continuation.yield(.closed(error))
                    }
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    public func subscribeToAll() async throws {
        guard let connection else { throw HubError.notConnected }
        _ = try await connection.invoke("SubscribeToAll", arguments: [])
    }

    public func resume(after lastSeenId: Int64) async throws -> ReplayResult {
        guard let connection else { throw HubError.notConnected }
        guard let data = try await connection.invoke("Resume", arguments: [lastSeenId]) else { throw HubError.protocolViolation }
        return try JSONDecoder.fileAudit.decode(ReplayResult.self, from: data)
    }

    public func disconnect() async {
        await connection?.stop()
        connection = nil
    }

    /// Server → Client-Methoden laut `AuditHub` und `SignalRLedgerAlertSink`.
    static func signal(target: String, arguments: [Data]) -> FeedSignal? {
        guard let first = arguments.first else { return nil }
        let decoder = JSONDecoder.fileAudit
        switch target {
        case "ReceiveAuditEvent":
            return (try? decoder.decode(EventDto.self, from: first)).map(FeedSignal.event)
        case "LedgerTamperAlert":
            return (try? decoder.decode(LedgerVerificationDto.self, from: first)).map(FeedSignal.tamper)
        case "LedgerVerified":
            return (try? decoder.decode(LedgerVerificationDto.self, from: first)).map(FeedSignal.verified)
        default:
            return nil
        }
    }
}

/// Erstbefüllung über `GET /api/events?pageSize=…` (neueste zuerst).
public struct RESTEventLoader: EventLoading {
    private let client: @Sendable () async -> APIClient?

    public init(client: @escaping @Sendable () async -> APIClient?) {
        self.client = client
    }

    public func latest(limit: Int) async throws -> [EventDto] {
        guard let client = await client() else { throw APIError.unauthorized }
        let page: EventPage = try await client.get("/api/events", query: [URLQueryItem(name: "pageSize", value: String(min(limit, 200)))])
        return page.items
    }
}

/// WebSockets über `URLSession` mit Bearer-Header.
public struct URLSessionWebSocketFactory: WebSocketFactory {
    private let session: URLSession

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public func open(url: URL, token: String) async throws -> any WebSocketChannel {
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let task = session.webSocketTask(with: request)
        task.maximumMessageSize = 1 << 20
        task.resume()
        return URLSessionWebSocketChannel(task: task)
    }
}

/// `URLSessionWebSocketTask` ist threadsicher, aber nicht als `Sendable` markiert.
struct URLSessionWebSocketChannel: WebSocketChannel, @unchecked Sendable {
    let task: URLSessionWebSocketTask

    func send(_ text: String) async throws {
        try await task.send(.string(text))
    }

    func receive() async throws -> String {
        switch try await task.receive() {
        case let .string(text): return text
        case let .data(data): return String(decoding: data, as: UTF8.self)
        @unknown default: throw HubError.protocolViolation
        }
    }

    func close() async {
        task.cancel(with: .normalClosure, reason: nil)
    }
}
