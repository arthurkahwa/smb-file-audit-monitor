import Foundation

/// Hält den Server-Status für die Server-Übersicht.
struct ServerSummary: Decodable, Sendable, Identifiable {
    let id: Int
    let name: String
    let displayName: String
    let enabled: Bool
    let isOnline: Bool
    let eventCount: Int
    let suspiciousEventCount: Int
    let lastEventOn: Date?
    let dbWriteOk: Bool
}

/// Hält den Freigaben-Status für die Freigaben-Übersicht.
struct ShareSummary: Decodable, Sendable, Identifiable {
    let id: Int
    let name: String
    let displayName: String
    let enabled: Bool
    let enableReadAuditing: Bool
    let eventCount: Int
    let suspiciousEventCount: Int
}

/// Steuert die Server-Liste und Navigation zu den Freigaben.
@MainActor
@Observable
final class ServersViewModel {
    var servers: [ServerSummary] = []
    var isLoading = false
    var errorMessage: String?

    /// Server-URL (wird aus HubConnectionManager übernommen).
    private var serverUrl: String { "" }

    /// Token für die Autorisierung.
    private var token: String?

    /// Gibt das aktuelle Token zurück (wird vom App-Context gesetzt).
    func setToken(_ token: String?) {
        self.token = token
    }

    /// Lädt alle Server mit Gesundheitsstatus.
    func loadServers() async {
        await MainActor.run {
            isLoading = true
            errorMessage = nil
        }

        defer { Task { @MainActor { isLoading = false } } }

        guard let url = URL(string: serverUrl.appending("/api/servers")) else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        applyToken(to: &request)

        do {
            let (data, _) = try await URLSession.shared.data(for: request)
            let decoded = try JSONDecoder().decode([ServerSummary].self, from: data)
            await MainActor.run {
                servers = decoded
            }
        } catch {
            await MainActor.run {
                errorMessage = error.localizedDescription
            }
        }
    }

    /// Wendet das JWT-Token auf einen Request an.
    private func applyToken(to request: inout URLRequest) {
        guard let token else { return }
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    }
}
