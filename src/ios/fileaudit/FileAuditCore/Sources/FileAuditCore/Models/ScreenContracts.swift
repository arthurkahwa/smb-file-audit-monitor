import Foundation

// Verträge für Server/Freigaben (`Servers/ServerModels.cs`), ML (`Ml/MlDtos.cs`) und Ledger (`Ledger/LedgerDtos.cs`).

/// Zustand eines Dateiservers (`ServerHealth`): Online, Offline, Disabled.
public enum ServerStatus: Codable, Sendable, Hashable {
    case online
    case offline
    case disabled
    case unknown(String)

    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        switch raw {
        case "Online": self = .online
        case "Offline": self = .offline
        case "Disabled": self = .disabled
        default: self = .unknown(raw)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .online: try container.encode("Online")
        case .offline: try container.encode("Offline")
        case .disabled: try container.encode("Disabled")
        case let .unknown(raw): try container.encode(raw)
        }
    }
}

/// Überwachter Dateiserver.
public struct ServerDto: Codable, Sendable, Hashable, Identifiable {
    public let id: Int
    public let displayName: String
    public let machineName: String
    public let status: ServerStatus
    public let lastHeartbeatOn: Date?
    public let watcherVersion: String?
    public let lastScrubOn: Date?
    public let shareCount: Int
    public let auditProblemCount: Int
    public let enableFileShareAuditing: Bool

    /// Roter Hinweis oben in der App, sobald ein Server offline ist.
    public static func anyOffline(_ servers: [ServerDto]) -> Bool {
        servers.contains { $0.status == .offline }
    }
}

/// Audit-Konfigurationsstatus einer Freigabe; `severity` ist None, Warning oder Critical.
public struct AuditStatusDto: Codable, Sendable, Hashable {
    public let state: String
    public let severity: String
    public let checkedOn: Date?

    public init(state: String, severity: String, checkedOn: Date?) {
        self.state = state
        self.severity = severity
        self.checkedOn = checkedOn
    }
}

/// Überwachte Freigabe.
public struct ShareDto: Codable, Sendable, Hashable, Identifiable {
    public let id: Int
    public let serverId: Int
    public let serverName: String
    public let uncPath: String
    public let displayName: String
    public let isEnabled: Bool
    public let unresolved: Bool
    public let includeSubdirectories: Bool
    public let enableReadAuditing: Bool
    public let lastEventOn: Date?
    public let coverageOn: Date?
    public let audit: AuditStatusDto

    public init(id: Int, serverId: Int, serverName: String, uncPath: String, displayName: String, isEnabled: Bool,
                unresolved: Bool, includeSubdirectories: Bool, enableReadAuditing: Bool, lastEventOn: Date?,
                coverageOn: Date?, audit: AuditStatusDto) {
        self.id = id
        self.serverId = serverId
        self.serverName = serverName
        self.uncPath = uncPath
        self.displayName = displayName
        self.isEnabled = isEnabled
        self.unresolved = unresolved
        self.includeSubdirectories = includeSubdirectories
        self.enableReadAuditing = enableReadAuditing
        self.lastEventOn = lastEventOn
        self.coverageOn = coverageOn
        self.audit = audit
    }

    /// Freigaben eines Servers als Abschnitt.
    public struct Group: Sendable, Hashable, Identifiable {
        public let serverId: Int
        public let serverName: String
        public let shares: [ShareDto]
        public var id: Int { serverId }
    }

    /// Nach Servername gruppiert, innerhalb nach Anzeigename sortiert.
    public static func groupedByServer(_ shares: [ShareDto]) -> [Group] {
        Dictionary(grouping: shares, by: \.serverId)
            .map { id, items in
                Group(serverId: id, serverName: items[0].serverName,
                      shares: items.sorted { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending })
            }
            .sorted { $0.serverName.localizedStandardCompare($1.serverName) == .orderedAscending }
    }
}

/// `PUT /api/servers/{id}` – nur gesetzte Felder werden übernommen.
public struct UpdateServerDto: Encodable, Sendable {
    public var displayName: String?
    public var isEnabled: Bool?

    public init(displayName: String? = nil, isEnabled: Bool? = nil) {
        self.displayName = displayName
        self.isEnabled = isEnabled
    }
}

/// `PUT /api/shares/{id}` – nur gesetzte Felder werden übernommen.
public struct UpdateShareDto: Encodable, Sendable {
    public var displayName: String?
    public var isEnabled: Bool?
    public var enableReadAuditing: Bool?

    public init(displayName: String? = nil, isEnabled: Bool? = nil, enableReadAuditing: Bool? = nil) {
        self.displayName = displayName
        self.isEnabled = isEnabled
        self.enableReadAuditing = enableReadAuditing
    }
}

/// Wert eines Diagrammsegments.
public struct LabeledCount: Sendable, Hashable, Identifiable {
    public let label: String
    public let count: Int64
    public var id: String { label }
}

/// `GET /api/ml/summary`.
public struct MlSummary: Codable, Sendable, Hashable {
    public struct ServerSnapshot: Codable, Sendable, Hashable, Identifiable {
        public let id: Int
        public let name: String
        public let eventCount: Int64
        public let suspiciousCount: Int64
    }

    public let todayCount: Int64
    public let suspiciousCount: Int64
    public let highRiskCount: Int64
    public let serversOnline: Int
    public let byAction: [String: Int64]
    public let byRisk: [String: Int64]
    public let byServer: [ServerSnapshot]

    /// Risikoverteilung in fester Reihenfolge Low → Critical (fehlende Stufen mit 0).
    public var riskSlices: [LabeledCount] {
        ["Low", "Medium", "High", "Critical"].map { LabeledCount(label: $0, count: byRisk[$0] ?? 0) }
    }

    /// Aktionen in fester Reihenfolge (Create, Update, Delete, Rename, dann übrige alphabetisch), nur vorhandene.
    public var actionBars: [LabeledCount] {
        let order = ["Create", "Update", "Delete", "Rename"]
        let known = order.compactMap { key in byAction[key].map { LabeledCount(label: key, count: $0) } }
        let rest = byAction.keys.filter { !order.contains($0) }.sorted().map { LabeledCount(label: $0, count: byAction[$0]!) }
        return known + rest
    }
}

/// `GET /api/ml/trends?hours=` – stündliche Zeitreihe.
public struct TrendPoint: Codable, Sendable, Hashable, Identifiable {
    public let hour: Date
    public let total: Int64
    public let suspicious: Int64
    public let highRisk: Int64
    public var id: Date { hour }
}

/// Zeitraum des Verlaufsdiagramms (Spec: 24 h / 48 h / 7 Tage).
public enum TrendRange: String, CaseIterable, Sendable, Hashable, Identifiable {
    case day, twoDays, week

    public var id: String { rawValue }

    public var hours: Int {
        switch self {
        case .day: 24
        case .twoDays: 48
        case .week: 168
        }
    }
}

/// `GET /api/ml/top-risky?limit=`.
public struct RiskyFile: Codable, Sendable, Hashable, Identifiable {
    public let filePath: String
    public let subjectId: Int64
    public let score: Double
    public let riskLevel: String?
    public let subjectName: String?
    public var id: String { "\(filePath)|\(subjectId)" }
    /// Klarname für die Anzeige, sonst Pseudonym.
    public var subjectLabel: String { subjectDisplay(name: subjectName, id: subjectId) }
}

/// `GET /api/ml/top-users?limit=` – Pseudonym und aufgelöster Klarname.
public struct TopUser: Codable, Sendable, Hashable, Identifiable {
    public let subjectId: Int64
    public let count: Int64
    public let avgScore: Double
    public let subjectName: String?
    public var id: Int64 { subjectId }
    /// Klarname für die Anzeige, sonst Pseudonym.
    public var subjectLabel: String { subjectDisplay(name: subjectName, id: subjectId) }
}

/// `GET /api/events/display`.
public struct EventDisplayDto: Codable, Sendable, Hashable {
    public let anomalyScoreThreshold: Double
}

/// `GET /api/ledger/status`.
public struct LedgerStatusDto: Codable, Sendable, Hashable {
    public enum Result: Sendable, Hashable {
        case unknown, passed, tamperDetected
    }

    public let lastResult: String
    public let lastVerifiedOn: Date?
    public let digestSource: String?
    public let lastFailureDetail: String?
    public let nextScheduledVerification: Date?
    public let configured: Bool

    public var result: Result {
        switch lastResult {
        case "Passed": .passed
        case "TamperDetected": .tamperDetected
        default: .unknown
        }
    }
}

/// `GET /api/ledger/history`.
public struct LedgerHistoryDto: Codable, Sendable, Hashable {
    public let items: [LedgerVerificationDto]
    public let page: Int
    public let pageSize: Int
    public let total: Int
}

/// `GET /api/deadletters` (ohne Nutzlast).
public struct DeadLetterOverview: Codable, Sendable, Hashable {
    public let pending: Int
    public let replayed: Int
    public let discarded: Int
}
