import Foundation

/// Filterkriterien für die Ereignisabfrage.
struct EventFilter: Sendable {
    var serverId: Int? = nil
    var shareId: Int? = nil
    var action: String? = nil
    var from: Date? = nil
    var to: Date? = nil
}

/// ViewModel für die paginierte Ereignisprotokoll-Ansicht.
@MainActor
@Observable
final class EventLogViewModel {
    var events: [EventDto] = []
    var isLoading = false
    var isLoadingMore = false
    var hasMorePages = true
    var errorMessage: String?

    /// Aktuelle Filter.
    var filter: EventFilter = EventFilter() {
        didSet { reset() }
    }

    /// Server-URL.
    private var serverUrl: String { "" }

    /// Token.
    private var token: String?

    /// Nächster Cursor für die Paginierung.
    private var nextCursor: Int64?

    /// Setzt den Token für die API-Anfragen.
    func setToken(_ token: String?) {
        self.token = token
    }

    /// Lädt die erste Seite der Ereignisse.
    func loadEvents() async {
        reset()
        await fetchPage(hardReset: true)
    }

    /// Lädt die nächste Seite (ältere Ereignisse, niedrigere IDs).
    func loadMore() async {
        guard !isLoadingMore, hasMorePages else { return }
        await fetchPage()
    }

    // MARK: - Internal

    private func reset() {
        events = []
        nextCursor = nil
        hasMorePages = true
        errorMessage = nil
    }

    private func fetchPage(hardReset: Bool = false) async {
        if hardReset {
            await MainActor.run {
                isLoading = true
                isLoadingMore = false
            }
        } else {
            await MainActor.run { isLoadingMore = true }
        }
        defer { Task { @MainActor { isLoading = false; isLoadingMore = false } } }

        guard let url = buildRequestUrl() else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        applyToken(to: &request)

        do {
            let (data, _) = try await URLSession.shared.data(for: request)
            let decoded = try JSONDecoder().decode(EventPage.self, from: data)
            await MainActor.run {
                if hardReset {
                    events = decoded.items
                } else {
                    events.append(contentsOf: decoded.items)
                }
                nextCursor = decoded.nextCursor
                hasMorePages = decoded.nextCursor != nil
            }
        } catch {
            await MainActor.run {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func buildRequestUrl() -> URL? {
        var components = URLComponents(string: serverUrl.appending("/api/events"))!

        // Paginierung: beforeId = nächster Cursor (geringere IDs = ältere Events).
        if let cursor = nextCursor ?? (hardReset ? nil : events.last?.id) {
            components.queryItems = [URLQueryItem(name: "beforeId", value: "\(cursor)")]
        } else {
            components.queryItems = [URLQueryItem(name: "pageSize", value: "50")]
        }

        // Filter.
        if let serverId = filter.serverId {
            components.queryItems?.append(URLQueryItem(name: "serverId", value: "\(serverId)"))
        }
        if let shareId = filter.shareId {
            components.queryItems?.append(URLQueryItem(name: "shareId", value: "\(shareId)"))
        }
        if let action = filter.action?.lowercased() {
            components.queryItems?.append(URLQueryItem(name: "action", value: action))
        }
        if let from = filter.from {
            components.queryItems?.append(URLQueryItem(name: "from", value: from.ISO8601Format()))
        }
        if let to = filter.to {
            components.queryItems?.append(URLQueryItem(name: "to", value: to.ISO8601Format()))
        }

        return components.url
    }

    private func applyToken(to request: inout URLRequest) {
        guard let token else { return }
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    }
}
