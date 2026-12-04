import Foundation

/// Filter des Ereignisprotokolls für `GET /api/events` (Whitelist/Grenzen wie `EventFilterParser`).
public struct EventLogQuery: Sendable, Hashable {
    public static let maxPageSize = 200

    public var serverId: Int?
    public var shareId: Int?
    public var action: String?
    public var attribution: String?
    public var from: Date?
    public var to: Date?
    public var subjectId: Int64?
    public var pageSize = 50

    public init() {}

    public var queryItems: [URLQueryItem] { queryItems(before: nil) }

    /// Abfrageparameter; `before` ist der Keyset-Cursor der nächsten Seite.
    public func queryItems(before: Int64?) -> [URLQueryItem] {
        var items: [URLQueryItem] = []
        func add(_ name: String, _ value: String?) {
            if let value { items.append(URLQueryItem(name: name, value: value)) }
        }
        add("serverId", serverId.map(String.init))
        add("shareId", shareId.map(String.init))
        add("action", action)
        add("attribution", attribution)
        add("from", from.map(Self.format))
        add("to", to.map(Self.format))
        add("subjectId", subjectId.map(String.init))
        add("before", before.map(String.init))
        add("pageSize", String(min(max(pageSize, 1), Self.maxPageSize)))
        return items
    }

    private static func format(_ date: Date) -> String {
        date.formatted(.iso8601)
    }
}
