import Foundation
@testable import FileAuditCore

/// Skriptbarer HTTP-Transport: Antworten je „METHODE Pfad“, alle Anfragen werden protokolliert.
actor FakeHTTP: HTTPTransport {
    struct Reply {
        var status: Int
        var body: String
    }

    private(set) var requests: [URLRequest] = []
    private var replies: [String: [Reply]] = [:]
    var failure: (any Error)?

    func on(_ method: String, _ path: String, status: Int = 200, body: String = "") {
        replies["\(method) \(path)", default: []].append(Reply(status: status, body: body))
    }

    func fail(with error: any Error) {
        failure = error
    }

    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        if let failure { throw failure }
        let key = "\(request.httpMethod ?? "GET") \(request.url!.path)"
        guard var queue = replies[key], !queue.isEmpty else {
            return (Data(), HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!)
        }
        let reply = queue.count > 1 ? queue.removeFirst() : queue[0]
        replies[key] = queue
        return (Data(reply.body.utf8),
                HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: nil, headerFields: nil)!)
    }

    func paths() -> [String] {
        requests.map { "\($0.httpMethod ?? "GET") \($0.url!.path)" }
    }
}

/// Sitzungsspeicher im Speicher (statt Keychain).
final class MemorySessionStore: SessionStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Session?

    init(_ session: Session? = nil) { stored = session }

    func load() -> Session? { lock.withLock { stored } }
    func save(_ session: Session) { lock.withLock { stored = session } }
    func clear() { lock.withLock { stored = nil } }
}

/// Einstellbare Uhr.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ now: Date = Date(timeIntervalSince1970: 1_800_000_000)) { current = now }

    var now: Date { lock.withLock { current } }
    func advance(_ seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
}

extension Date {
    var iso: String { ISO8601DateFormatter().string(from: self) }
}
