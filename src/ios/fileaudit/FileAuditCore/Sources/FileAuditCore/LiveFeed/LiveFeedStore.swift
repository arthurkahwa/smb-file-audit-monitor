import Foundation

/// Risikofilter des Live-Feeds (Spec: All | Suspicious | High Risk).
public enum RiskFilter: String, CaseIterable, Sendable, Hashable {
    case all
    case suspicious
    case highRisk
}

/// Filter des Live-Feeds; `nil` bedeutet „alle“.
public struct LiveFeedFilter: Sendable, Hashable {
    public var serverId: Int?
    public var shareId: Int?
    public var action: String?
    public var risk: RiskFilter

    public init(serverId: Int? = nil, shareId: Int? = nil, action: String? = nil, risk: RiskFilter = .all) {
        self.serverId = serverId
        self.shareId = shareId
        self.action = action
        self.risk = risk
    }

    public func matches(_ event: EventDto) -> Bool {
        if let serverId, event.serverId != serverId { return false }
        if let shareId, event.shareId != shareId { return false }
        if let action, event.action != action { return false }
        switch risk {
        case .all: return true
        case .suspicious: return event.isSuspicious == true
        case .highRisk: return event.isHighRisk
        }
    }
}

/// Ereignisvolumen eines Zeitintervalls (für die Sparkline).
public struct VolumeBucket: Sendable, Hashable, Identifiable {
    public let start: Date
    public let total: Int
    public let suspicious: Int
    public var id: Date { start }
}

/// Zuletzt empfangene Ereignisse, absteigend nach Ledger-Id, ohne Doppelte, begrenzt auf `capacity`.
public struct LiveFeedStore: Sendable, Equatable {
    public private(set) var events: [EventDto] = []
    /// Höchste bekannte Ledger-Id = Position für das Gap-Replay.
    public private(set) var lastSeenId: Int64 = 0
    public let capacity: Int

    public init(capacity: Int = 200, events: [EventDto] = []) {
        self.capacity = capacity
        merge(events)
    }

    public mutating func insert(_ event: EventDto) {
        merge([event])
    }

    public mutating func merge(_ incoming: [EventDto]) {
        guard !incoming.isEmpty else { return }
        var byId = Dictionary(events.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        for event in incoming { byId[event.id] = event }
        events = byId.values.sorted { $0.id > $1.id }.prefix(capacity).map { $0 }
        lastSeenId = max(lastSeenId, incoming.map(\.id).max() ?? 0)
    }

    /// Ersetzt den Bestand (Neuladen über REST); die Position folgt dem neuen Bestand.
    public mutating func replace(with fresh: [EventDto]) {
        events = []
        lastSeenId = 0
        merge(fresh)
    }

    public func filtered(_ filter: LiveFeedFilter) -> [EventDto] {
        events.filter(filter.matches)
    }

    /// Volumen in festen Intervallen über `span` Sekunden bis `end` (ältestes Intervall zuerst).
    public func volume(endingAt end: Date, span: TimeInterval, bucket: TimeInterval) -> [VolumeBucket] {
        let count = max(1, Int((span / bucket).rounded(.up)))
        let start = end.addingTimeInterval(-Double(count) * bucket)
        var totals = Array(repeating: 0, count: count)
        var suspicious = Array(repeating: 0, count: count)
        for event in events where event.timestamp >= start && event.timestamp < end {
            let index = min(count - 1, Int(event.timestamp.timeIntervalSince(start) / bucket))
            totals[index] += 1
            if event.isSuspicious == true { suspicious[index] += 1 }
        }
        return (0..<count).map {
            VolumeBucket(start: start.addingTimeInterval(Double($0) * bucket), total: totals[$0], suspicious: suspicious[$0])
        }
    }
}
