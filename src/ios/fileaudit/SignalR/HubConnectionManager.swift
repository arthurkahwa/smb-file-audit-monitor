import Foundation
import SwiftUI

/// Wrapper für die SignalR-WebSocket-Verbindung zum Audit-Hub.
/// Da es keinen nativen Swift SignalR Client gibt, wird das JSON-Protokoll
/// manuell über Raw WebSockets implementiert (JSON-RPC 3.0 über WebSocket).
@MainActor
@Observable
final class HubConnectionManager {
    /// Callback für eingehende Audit-Ereignisse.
    var onReceiveAuditEvent: ((EventDto) -> Void)?

    /// Verbunden mit dem Hub.
    var isConnected: Bool { webSocket != nil && webSocket?.state == .open }

    /// Aktuelle Gruppensubscribtions.
    private var subscriptions: Set<String> = []

    /// Server-Basis-URL (z.B. "https://fileaudit.ap-architekten.local").
    var serverUrl: String = ""

    /// JWT-Token für die Autorisierung.
    private(set) var token: String?

    /// Verbundene Verbindungs-ID vom Hub.
    private(set) var connectionId: String?

    private var webSocket: WebSocketTask?

    /// Zustand des WebSocket-Messagers.
    private enum MessageState {
        case negotiation
        case subscribed
        case waitingForMessages
    }

    private var state: MessageState = .negotiation

    /// Mindest- und Maximalverzögerung beim Wiederverbindungsversuch (in Sekunden).
    private let minReconnectDelay: TimeInterval = 1
    private let maxReconnectDelay: TimeInterval = 30
    private var currentReconnectDelay: TimeInterval = 1

    /// Startet die SignalR-Verbindung zum Hub: Negotiate → WebSocket → Subscriptions.
    func connect() async throws {
        try await negotiate()
        try await establishWebSocket()
        try await sendInitialSubscriptions()
        startReadingMessages()
        state = .subscribed
    }

    /// Schließt die Verbindung zum Hub.
    func disconnect() {
        webSocket?.cancel(with: .goingAway, reason: nil)
        webSocket = nil
        subscriptions.removeAll()
        state = .negotiation
        connectionId = nil
    }

    // MARK: - Connection Phases

    /// Negotiationsphase: POST /hubs/audit/negotiate mit JWT → WebSockets-Transport auswählen.
    private func negotiate() async throws {
        var urlComponents = URLComponents(string: serverUrl.appending("/hubs/audit/negotiate"))!
        urlComponents.queryItems = [URLQueryItem(name: "access_token", value: token)]
        let url = urlComponents.url!

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        let (data, response) = try await URLSession.shared.data(for: request)

        guard let httpResponse = response as? HTTPURLResponse, httpResponse.statusCode == 200 else {
            throw HubError.negotiationFailed("Negotiation fehlgeschlagen: HTTP \(response.response?.statusCode ?? 0)")
        }

        let negotiationResult = try JSONDecoder().decode(NegotiationResponse.self, from: data)
        connectionId = negotiationResult.connectionId
    }

    /// Stellt die WebSocket-Verstellung her und beginnt mit der Nachrichtenverarbeitung.
    private func establishWebSocket() async throws {
        let query = connectionId.map { "id=\($0)" } ?? ""
        var components = URLComponents(string: serverUrl.appending("/hubs/audit"))!
        components.queryItems = [
            URLQueryItem(name: "access_token", value: token),
        ]
        if !query.isEmpty {
            components.queryItems?.append(URLQueryItem(name: "id", value: query.replacingOccurrences(of: "id=", with: "")))
        }

        let url = components.url!
        webSocket = URLSession.shared.webSocketTask(url: url)
        webSocket?.resume()
    }

    /// Sendet die initialen Subscription-Nachrichten (SubscribeToAll).
    private func sendInitialSubscriptions() async throws {
        try await sendJsonRpc(type: 1, intent: "SubscribeToAll")
    }

    // MARK: - Message Handling

    /// Startet die asynchrane Leseschleife für eingehende WebSocket-Nachrichten.
    private func startReadingMessages() {
        Task {
            await readLoop()
        }
    }

    /// Hauptlese-Schleife: empfängt JSON-RPC-Nachrichten vom Hub und ruft den Callback auf.
    private func readLoop() async {
        while true {
            do {
                switch await webSocket?.receive() {
                case .string(let text):
                    await handleReceivedMessage(text)
                case .data(let data):
                    if let text = String(data: data, encoding: .utf8) {
                        await handleReceivedMessage(text)
                    }
                case .failure(let error):
                    debugPrint("WebSocket-Fehler: \(error.localizedDescription)")
                    // Versuche Wiederverbindung mit exponentiellem Backoff.
                    try await Task.sleep(nanoseconds: UInt64(currentReconnectDelay * 1_000_000_000))
                    currentReconnectDelay = min(currentReconnectDelay * 2, maxReconnectDelay)
                    continue
                @unknown default:
                    continue
                }
                currentReconnectDelay = minReconnectDelay // Reset auf Minimalverzögerung
            } catch {
                debugPrint("Lesefehler: \(error.localizedDescription)")
                try? await Task.sleep(nanoseconds: UInt64(currentReconnectDelay * 1_000_000_000))
                currentReconnectDelay = min(currentReconnectDelay * 2, maxReconnectDelay)
            }
        }
    }

    /// Verarbeitet eine empfangene JSON-RPC-Nachricht nach ihrem Typ.
    private func handleReceivedMessage(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }

        do {
            guard let data = trimmed.data(using: .utf8),
                  var json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }

            switch json["type"] as? Int {
            case 6: // Invocation — ein Audit-Ereignis.
                if let item = json["item"] as? [String: Any],
                   let event = try? JSONSerialization.data(withJSONObject: item),
                   let dto = try? JSONDecoder().decode(EventDto.self, from: event) {
                    Task { @MainActor in
                        onReceiveAuditEvent?(dto)
                    }
                }
            case 1: // Subscribe response.
                break
            case 3: // Return — erfolgreiche Antwort.
                break
            case 10: // Close — Verbindung wurde vom Server geschlossen.
                debugPrint("SignalR-Verbindung vom Server geschlossen.")
                throw HubError.connectionClosed
            case 11: // Error — Fehlermeldung vom Server.
                debugPrint("SignalR-Fehler: \(json["error"] as? String ?? "Unbekannt")")
            default:
                break
            }
        } catch {
            debugPrint("Fehler beim Verarbeiten der Nachricht: \(error.localizedDescription)")
        }
    }

    /// Sendet eine JSON-RPC-Nachricht über den WebSocket.
    private func sendJsonRpc(type: Int, intent: String? = nil, arguments: [[String: Any]]? = nil) async throws {
        guard let ws = webSocket, ws.state == .open else {
            throw HubError.notConnected
        }

        var message: [String: Any] = ["type": type]
        if let intent { message["intent"] = intent }
        if let args = arguments { message["arguments"] = args }

        let data = try JSONSerialization.data(withJSONObject: message)
        ws.send(data)
    }

    // MARK: - REST Helpers

    /// Holt alle Server und Freigaben zur Anzeige im Filter.
    func fetchLookups() async throws -> EventLookups {
        let url = URL(string: serverUrl.appending("/api/events/lookups"))!
        var request = URLRequest(url: url)
        applyAuthorization(to: &request)
        let (data, _) = try await URLSession.shared.data(for: request)
        return try JSONDecoder().decode(EventLookups.self, from: data)
    }

    /// Holt die angezeigten Ereigniseinstellungen (Schwellwerte usw.).
    func fetchDisplaySettings() async throws -> EventDisplayDto {
        let url = URL(string: serverUrl.appending("/api/events/display"))!
        var request = URLRequest(url: url)
        applyAuthorization(to: &request)
        let (data, _) = try await URLSession.shared.data(for: request)
        return try JSONDecoder().decode(EventDisplayDto.self, from: data)
    }

    /// Holt historische Ereignisse über REST (für den Start nach einem Neustart).
    func fetchHistorical(beforeId: Int64? = nil, pageSize: Int = 50) async throws -> EventPage {
        var components = URLComponents(string: serverUrl.appending("/api/events"))!
        components.queryItems = [URLQueryItem(name: "pageSize", value: "\(pageSize)")]
        if let beforeId {
            components.queryItems?.append(URLQueryItem(name: "beforeId", value: "\(beforeId)"))
        }
        let url = components.url!
        var request = URLRequest(url: url)
        applyAuthorization(to: &request)
        let (data, _) = try await URLSession.shared.data(for: request)
        return try JSONDecoder().decode(EventPage.self, from: data)
    }

    /// Wendet das Token auf einen bestehenden Request an.
    private func applyAuthorization(to request: inout URLRequest) {
        guard let token else { return }
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    }
}

// MARK: - DTOs

/// Antwort der Negotiation-Phase.
struct NegotiationResponse: Decodable {
    let connectionId: String
}

/// Auswahlliste für die Filteransicht.
struct EventLookups: Decodable {
    let servers: [LookupItem]
    let shares: [ShareLookupItem]
}

/// Ein Eintrag der Auswahlliste.
struct LookupItem: Decodable, Sendable {
    let id: Int
    let name: String
}

/// Freigabe in der Auswahlliste, mit zugehörigem Server.
struct ShareLookupItem: Decodable, Sendable {
    let id: Int
    let name: String
    let serverId: Int
}

/// Anzeigeparameter des Ereignisprotokolls: Anomalie-Schwellwert.
struct EventDisplayDto: Decodable {
    let anomalyScoreThreshold: Double
}

/// Eine Seite, absteigend nach Id.
struct EventPage: Decodable {
    let items: [EventDto]
    let nextCursor: Int64?
}

enum HubError: LocalizedError {
    case notConnected
    case negotiationFailed(String)
    case connectionClosed
    case subscriptionFailed

    var errorDescription: String? {
        switch self {
        case .notConnected: "Nicht mit dem Hub verbunden."
        case .negotiationFailed(let msg): "Negotiation fehlgeschlagen: \(msg)"
        case .connectionClosed: "Verbindung vom Server geschlossen."
        case .subscriptionFailed: "Subskription fehlgeschlagen."
        }
    }
}
