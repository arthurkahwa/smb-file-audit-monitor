import Foundation

/// Spiegel der Backend-Modelle: eine Ledger-Zeile für Web und iPad.
/// Enthält ausschließlich das Pseudonym SubjectId — keine Klarnamen, keine SIDs.
struct EventDto: Decodable, Sendable {
    let id: Int64
    let timestamp: Date
    let action: String
    let filePath: String
    let pathTruncated: Bool
    let oldFilePath: String?
    let serverId: Int
    let serverName: String
    let shareId: Int
    let shareName: String
    let attributionState: String
    let correlationConfidence: Double
    let subjectId: Int64
    let riskLevel: String?
    let anomalyScore: Double?
    let isSuspicious: Bool?

    enum CodingKeys: String, CodingKey {
        case id, action, filePath, pathTruncated, oldFilePath
        case serverId, serverName, shareId, shareName
        case attributionState, correlationConfidence
        case subjectId, riskLevel, anomalyScore, isSuspicious
        case timestamp = "timeStamp"
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(Int64.self, forKey: .id)
        action = try container.decode(String.self, forKey: .action)
        filePath = try container.decode(String.self, forKey: .filePath)
        pathTruncated = try container.decode(Bool.self, forKey: .pathTruncated)
        oldFilePath = try container.decodeIfPresent(String.self, forKey: .oldFilePath)
        serverId = try container.decode(Int.self, forKey: .serverId)
        serverName = try container.decode(String.self, forKey: .serverName)
        shareId = try container.decode(Int.self, forKey: .shareId)
        shareName = try container.decode(String.self, forKey: .shareName)
        attributionState = try container.decode(String.self, forKey: .attributionState)
        correlationConfidence = try container.decode(Double.self, forKey: .correlationConfidence)
        subjectId = try container.decode(Int64.self, forKey: .subjectId)
        riskLevel = try container.decodeIfPresent(String.self, forKey: .riskLevel)
        anomalyScore = try container.decodeIfPresent(Double.self, forKey: .anomalyScore)
        isSuspicious = try container.decodeIfPresent(Bool.self, forKey: .isSuspicious)
        // Timestamp kommt als ISO-8601-Zeichenkette.
        let tsString = try container.decode(String.self, forKey: .timestamp)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetCalendar, .withFractionalSeconds]
        if let date = formatter.date(from: tsString) {
            timestamp = date
        } else {
            timestamp = Date.now
        }
    }
}
