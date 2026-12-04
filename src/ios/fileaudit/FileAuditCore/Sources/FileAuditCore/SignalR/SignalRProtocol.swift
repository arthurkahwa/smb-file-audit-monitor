import Foundation

/// Nachricht des SignalR-JSON-Hub-Protokolls (Version 1). Argumente/Ergebnisse bleiben rohes JSON,
/// damit der Aufrufer sie mit `JSONDecoder.fileAudit` typisiert dekodiert.
public enum HubMessage: Equatable, Sendable {
    case invocation(target: String, arguments: [Data])
    case completion(invocationId: String, result: Data?, error: String?)
    case ping
    case close(error: String?, allowReconnect: Bool)
    case other
}

/// Antwort von `POST <hub>/negotiate?negotiateVersion=1`.
public struct NegotiateResponse: Decodable, Sendable {
    public struct Transport: Decodable, Sendable {
        public let transport: String
    }

    public let connectionId: String?
    public let connectionToken: String?
    public let availableTransports: [Transport]?

    public var supportsWebSockets: Bool {
        availableTransports?.contains { $0.transport == "WebSockets" } ?? false
    }
}

/// Kodierung und Zerlegung des SignalR-JSON-Protokolls (eigene Umsetzung ohne Fremdbibliothek).
public enum SignalRProtocol {
    /// Nachrichtentrenner (ASCII Record Separator).
    public static let separator: Character = "\u{1e}"

    public static let handshakeRequest = "{\"protocol\":\"json\",\"version\":1}\u{1e}"
    public static let pingMessage = "{\"type\":6}\u{1e}"

    /// Zerlegt einen empfangenen Text in einzelne JSON-Nachrichten.
    public static func frames(_ text: String) -> [String] {
        text.split(separator: separator, omittingEmptySubsequences: true).map(String.init)
    }

    /// Handshake-Antwort: `nil` = akzeptiert, sonst Fehlermeldung des Servers.
    public static func parseHandshake(_ frame: String) throws -> String? {
        let object = try JSONSerialization.jsonObject(with: Data(frame.utf8)) as? [String: Any]
        return object?["error"] as? String
    }

    public static func parse(_ frame: String) throws -> HubMessage {
        guard let object = try JSONSerialization.jsonObject(with: Data(frame.utf8)) as? [String: Any],
              let type = object["type"] as? Int else {
            throw HubError.protocolViolation
        }
        switch type {
        case 1:
            guard let target = object["target"] as? String else { throw HubError.protocolViolation }
            let arguments = try (object["arguments"] as? [Any] ?? []).map(raw)
            return .invocation(target: target, arguments: arguments)
        case 3:
            guard let id = object["invocationId"] as? String else { throw HubError.protocolViolation }
            let result = try object["result"].flatMap { $0 is NSNull ? nil : try raw($0) }
            return .completion(invocationId: id, result: result, error: object["error"] as? String)
        case 6:
            return .ping
        case 7:
            return .close(error: object["error"] as? String, allowReconnect: object["allowReconnect"] as? Bool ?? false)
        default:
            return .other
        }
    }

    /// Kodiert einen Aufruf mit Abschluss (`invocationId`) inklusive Trenner.
    public static func invocation(id: String, target: String, arguments: [any Encodable & Sendable]) throws -> String {
        let encoder = JSONEncoder.fileAudit
        let args = try arguments.map { try String(decoding: encoder.encode($0), as: UTF8.self) }.joined(separator: ",")
        let targetJSON = try String(decoding: encoder.encode(target), as: UTF8.self)
        let idJSON = try String(decoding: encoder.encode(id), as: UTF8.self)
        return "{\"type\":1,\"invocationId\":\(idJSON),\"target\":\(targetJSON),\"arguments\":[\(args)]}\u{1e}"
    }

    public static func negotiateURL(_ address: ServerAddress, hubPath: String) -> URL {
        address.endpoint(hubPath + "/negotiate").appending(queryItems: [URLQueryItem(name: "negotiateVersion", value: "1")])
    }

    public static func webSocketURL(_ address: ServerAddress, hubPath: String, connectionToken: String) -> URL {
        var components = URLComponents(url: address.endpoint(hubPath), resolvingAgainstBaseURL: false)!
        components.scheme = "wss"
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "+&=")
        let encoded = connectionToken.addingPercentEncoding(withAllowedCharacters: allowed) ?? connectionToken
        components.percentEncodedQuery = "id=\(encoded)"
        return components.url!
    }

    private static func raw(_ value: Any) throws -> Data {
        try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed])
    }
}

/// Fehler der Hub-Verbindung.
public enum HubError: Error, Equatable, LocalizedError {
    case protocolViolation
    case handshakeRejected(String)
    case webSocketsUnavailable
    case invocationFailed(String)
    case notConnected
    case serverTimeout
    case closedByServer(String?)

    public var errorDescription: String? {
        switch self {
        case .protocolViolation: "Ungültige Nachricht vom Live-Hub."
        case let .handshakeRejected(message): "Der Live-Hub hat die Verbindung abgelehnt: \(message)"
        case .webSocketsUnavailable: "Der Server bietet keine WebSockets an (IIS-Feature „WebSocket-Protokoll“ fehlt)."
        case let .invocationFailed(message): message
        case .notConnected: "Keine Verbindung zum Live-Hub."
        case .serverTimeout: "Der Live-Hub antwortet nicht mehr."
        case let .closedByServer(message): message ?? "Der Live-Hub hat die Verbindung beendet."
        }
    }
}
