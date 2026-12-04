import Foundation

/// Textkanal eines WebSockets (App: `URLSessionWebSocketTask`, Tests: Attrappe).
public protocol WebSocketChannel: Sendable {
    func send(_ text: String) async throws
    func receive() async throws -> String
    func close() async
}

/// Öffnet WebSockets mit Bearer-Token im Authorization-Header (kein Token im Query-String).
public protocol WebSocketFactory: Sendable {
    func open(url: URL, token: String) async throws -> any WebSocketChannel
}

/// Ereignis aus dem Hub: Server-Aufruf oder Verbindungsende.
public enum HubEvent: Sendable {
    case message(target: String, arguments: [Data])
    case closed((any Error)?)
}

/// Minimaler SignalR-Client (JSON-Protokoll über WebSockets) für `/hubs/audit`.
/// Eine Instanz entspricht einer Verbindung; nach `closed` wird für den Reconnect eine neue erzeugt.
public actor HubConnection {
    /// Abstand der Keep-Alive-Pings (SignalR-Standard 15 s).
    public static let keepAliveInterval: Duration = .seconds(15)
    /// Ohne Nachricht vom Server gilt die Verbindung nach dieser Zeit als tot (SignalR-Standard 30 s).
    public static let serverTimeout: Duration = .seconds(30)

    private let address: ServerAddress
    private let hubPath: String
    private let http: any HTTPTransport
    private let sockets: any WebSocketFactory
    private let token: @Sendable () async -> String?

    private var socket: (any WebSocketChannel)?
    private var continuation: AsyncStream<HubEvent>.Continuation?
    private var pending: [String: CheckedContinuation<Data?, any Error>] = [:]
    private var nextId = 0
    private var readTask: Task<Void, Never>?
    private var keepAliveTask: Task<Void, Never>?
    private var lastReceived = ContinuousClock.now
    private var finished = false

    public init(address: ServerAddress, hubPath: String, http: any HTTPTransport, sockets: any WebSocketFactory,
                token: @escaping @Sendable () async -> String?) {
        self.address = address
        self.hubPath = hubPath
        self.http = http
        self.sockets = sockets
        self.token = token
    }

    /// Verbindet (Negotiate → WebSocket → Handshake) und liefert den Ereignisstrom bis zum Verbindungsende.
    public func start() async throws -> AsyncStream<HubEvent> {
        guard let bearer = await token() else { throw APIError.unauthorized }

        var request = URLRequest(url: SignalRProtocol.negotiateURL(address, hubPath: hubPath), timeoutInterval: 30)
        request.httpMethod = "POST"
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await http.data(for: request)
        } catch {
            throw APIError.offline
        }
        switch response.statusCode {
        case 200..<300: break
        case 401: throw APIError.unauthorized
        case 403: throw APIError.forbidden
        default: throw APIError.server(status: response.statusCode, message: "Negotiate fehlgeschlagen.")
        }
        guard let negotiate = try? JSONDecoder().decode(NegotiateResponse.self, from: data),
              let connectionToken = negotiate.connectionToken ?? negotiate.connectionId else {
            throw HubError.protocolViolation
        }
        guard negotiate.supportsWebSockets else { throw HubError.webSocketsUnavailable }

        let socket = try await sockets.open(
            url: SignalRProtocol.webSocketURL(address, hubPath: hubPath, connectionToken: connectionToken), token: bearer)
        self.socket = socket
        try await socket.send(SignalRProtocol.handshakeRequest)

        // Die erste Nachricht ist die Handshake-Antwort; dahinter können bereits weitere Nachrichten stehen.
        let first = SignalRProtocol.frames(try await socket.receive())
        guard let handshake = first.first else { throw HubError.protocolViolation }
        if let error = try SignalRProtocol.parseHandshake(handshake) { throw HubError.handshakeRejected(error) }

        let (stream, continuation) = AsyncStream<HubEvent>.makeStream()
        self.continuation = continuation
        lastReceived = .now
        for frame in first.dropFirst() { handle(frame) }

        readTask = Task { [weak self] in await self?.readLoop(socket) }
        keepAliveTask = Task { [weak self] in await self?.keepAlive() }
        return stream
    }

    /// Ruft eine Hub-Methode auf und wartet auf deren Abschluss (rohes JSON-Ergebnis oder `nil`).
    public func invoke(_ target: String, arguments: [any Encodable & Sendable]) async throws -> Data? {
        guard let socket, !finished else { throw HubError.notConnected }
        nextId += 1
        let id = String(nextId)
        let text = try SignalRProtocol.invocation(id: id, target: target, arguments: arguments)
        return try await withCheckedThrowingContinuation { continuation in
            pending[id] = continuation
            Task {
                do {
                    try await socket.send(text)
                } catch {
                    self.fail(id: id, error: error)
                }
            }
        }
    }

    /// Beendet die Verbindung ohne Fehler.
    public func stop() async {
        let socket = self.socket
        finish(with: nil)
        await socket?.close()
    }

    // MARK: - Intern

    private func readLoop(_ socket: any WebSocketChannel) async {
        while !finished {
            do {
                let text = try await socket.receive()
                lastReceived = .now
                for frame in SignalRProtocol.frames(text) { handle(frame) }
            } catch {
                finish(with: error)
                return
            }
        }
    }

    private func keepAlive() async {
        while !finished {
            do {
                try await Task.sleep(for: Self.keepAliveInterval)
            } catch {
                return
            }
            if finished { return }
            if ContinuousClock.now - lastReceived > Self.serverTimeout {
                let socket = self.socket
                finish(with: HubError.serverTimeout)
                await socket?.close()
                return
            }
            try? await socket?.send(SignalRProtocol.pingMessage)
        }
    }

    private func handle(_ frame: String) {
        guard let message = try? SignalRProtocol.parse(frame) else { return }
        switch message {
        case let .invocation(target, arguments):
            continuation?.yield(.message(target: target, arguments: arguments))
        case let .completion(id, result, error):
            guard let waiting = pending.removeValue(forKey: id) else { return }
            if let error {
                waiting.resume(throwing: HubError.invocationFailed(error))
            } else {
                waiting.resume(returning: result)
            }
        case let .close(error, _):
            let socket = self.socket
            finish(with: HubError.closedByServer(error))
            Task { await socket?.close() }
        case .ping, .other:
            break
        }
    }

    private func fail(id: String, error: any Error) {
        pending.removeValue(forKey: id)?.resume(throwing: error)
    }

    private func finish(with error: (any Error)?) {
        guard !finished else { return }
        finished = true
        readTask?.cancel()
        keepAliveTask?.cancel()
        for (_, waiting) in pending { waiting.resume(throwing: error ?? HubError.notConnected) }
        pending.removeAll()
        continuation?.yield(.closed(error))
        continuation?.finish()
        continuation = nil
        socket = nil
    }
}
