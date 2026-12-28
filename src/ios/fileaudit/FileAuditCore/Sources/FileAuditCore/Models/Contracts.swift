import Foundation

// JSON-Verträge der Web-App (src/windows/SmbFileAuditMonitor.WebApp). Feldnamen 1:1 (camelCase).
// Das Ledger kennt nur das Pseudonym `subjectId`; `subjectName` löst der Server beim Lesen für berechtigte Rollen
// (Admin/Auditor) auf (Nutzerentscheidung 2026-12-04, Issue #85). Geschredderte oder unbekannte Subjekte tragen den
// Platzhalter „gelöschte Identität“. Ohne Namen (älterer Server) fällt die Anzeige auf das Pseudonym zurück.

/// Anzeige eines Subjekts: Klarname, sonst Pseudonym.
func subjectDisplay(name: String?, id: Int64) -> String {
    if let name, !name.isEmpty { return name }
    return "Subjekt \(id)"
}

/// Ledger-Zeile (`Events/EventModels.cs`); `id` ist zugleich die Sequenz für das Gap-Replay.
public struct EventDto: Codable, Sendable, Hashable, Identifiable {
    public let id: Int64
    public let timestamp: Date
    public let action: String
    public let filePath: String
    public let pathTruncated: Bool
    public let oldFilePath: String?
    public let serverId: Int
    public let serverName: String
    public let shareId: Int
    public let shareName: String
    public let attributionState: String
    public let correlationConfidence: Double
    public let subjectId: Int64
    public let riskLevel: String?
    public let anomalyScore: Double?
    public let isSuspicious: Bool?
    /// Aufgelöster Klarname (Anzeigename oder DOMÄNE\\Konto) oder Platzhalter; `nil`, wenn der Server keinen liefert.
    public let subjectName: String?

    public init(id: Int64, timestamp: Date, action: String, filePath: String, pathTruncated: Bool, oldFilePath: String?,
                serverId: Int, serverName: String, shareId: Int, shareName: String, attributionState: String,
                correlationConfidence: Double, subjectId: Int64, riskLevel: String?, anomalyScore: Double?, isSuspicious: Bool?,
                subjectName: String? = nil) {
        self.id = id
        self.timestamp = timestamp
        self.action = action
        self.filePath = filePath
        self.pathTruncated = pathTruncated
        self.oldFilePath = oldFilePath
        self.serverId = serverId
        self.serverName = serverName
        self.shareId = shareId
        self.shareName = shareName
        self.attributionState = attributionState
        self.correlationConfidence = correlationConfidence
        self.subjectId = subjectId
        self.riskLevel = riskLevel
        self.anomalyScore = anomalyScore
        self.isSuspicious = isSuspicious
        self.subjectName = subjectName
    }

    /// Klarname für die Anzeige, sonst Pseudonym.
    public var subjectLabel: String { subjectDisplay(name: subjectName, id: subjectId) }

    /// Hohes Risiko (High oder Critical).
    public var isHighRisk: Bool { riskLevel == "High" || riskLevel == "Critical" }
}

/// Seite von `GET /api/events`, absteigend nach Id; `nextCursor` ist der `before`-Wert der nächsten Seite.
public struct EventPage: Codable, Sendable {
    public let items: [EventDto]
    public let nextCursor: Int64?
}

/// Eintrag einer Auswahlliste.
public struct LookupItem: Codable, Sendable, Hashable, Identifiable {
    public let id: Int
    public let name: String
}

/// Eintrag der Benutzer-Filterauswahl (`GET /api/events/subjects`): Pseudonym und Klarname.
public struct SubjectLookupItem: Codable, Sendable, Hashable, Identifiable {
    public let id: Int64
    public let name: String
}

/// Freigabe in der Auswahlliste, mit zugehörigem Server.
public struct ShareLookupItem: Codable, Sendable, Hashable, Identifiable {
    public let id: Int
    public let name: String
    public let serverId: Int
}

/// Antwort von `GET /api/events/lookups`.
public struct EventLookups: Codable, Sendable, Equatable {
    public let servers: [LookupItem]
    public let shares: [ShareLookupItem]

    public init(servers: [LookupItem], shares: [ShareLookupItem]) {
        self.servers = servers
        self.shares = shares
    }
}

/// Antwort von `AuditHub.Resume`.
public struct ReplayResult: Codable, Sendable, Equatable {
    public enum Status: String, Codable, Sendable {
        /// Verpasste Zeilen liegen vollständig in `events`.
        case replayed
        /// Zu viele verpasst: Client lädt über REST neu.
        case refetch
    }

    public let status: Status
    public let events: [EventDto]
    public let latestId: Int64

    public init(status: Status, events: [EventDto], latestId: Int64) {
        self.status = status
        self.events = events
        self.latestId = latestId
    }
}

/// Antwort von `POST /api/auth/login` und `/api/auth/refresh`.
public struct TokenResponse: Codable, Sendable {
    public let token: String
    public let expiresOn: Date
    public let displayName: String
}

/// Antwort von `GET /api/me`.
public struct MeResponse: Codable, Sendable {
    public let name: String?
    public let roles: [String]
}

/// RFC-7807-Fehlerantwort der Web-App.
public struct ProblemDetails: Codable, Sendable {
    public let title: String?
    public let status: Int?
    public let detail: String?
}

/// Ergebnis einer Ledger-Verifikation (`LedgerTamperAlert` / `LedgerVerified` am Hub, Historie per REST).
public struct LedgerVerificationDto: Codable, Sendable, Hashable {
    public let succeeded: Bool
    public let verifiedOn: Date
    public let triggerType: String
    public let digestSource: String?
    public let failureDetail: String?
    public let durationMs: Int

    public init(succeeded: Bool, verifiedOn: Date, triggerType: String, digestSource: String?, failureDetail: String?, durationMs: Int) {
        self.succeeded = succeeded
        self.verifiedOn = verifiedOn
        self.triggerType = triggerType
        self.digestSource = digestSource
        self.failureDetail = failureDetail
        self.durationMs = durationMs
    }
}

/// Rollen laut `Auth/AuthOptions.cs` (AuthRoles).
public enum Roles {
    public static let admin = "FileAuditAdmins"
    public static let auditor = "SecurityAuditors"
}
