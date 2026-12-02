import Foundation

/// Steuert die Freigaben-Liste pro Server.
@MainActor
@Observable
final class SharesViewModel {
    var shares: [ShareSummary] = []
    var serverId: Int
    var isLoading = false
    var errorMessage: String?

    /// Server-URL (wird aus HubConnectionManager übernommen).
    private var serverUrl: String { "" }

    /// Token für die Autorisierung.
    private var token: String?

    func setToken(_ token: String?) {
        self.token = token
    }

    init(serverId: Int) {
        self.serverId = serverId
    }

    /// Lädt alle Freigaben, optional gefiltert nach Server-ID.
    func loadShares() async {
        await MainActor.run {
            isLoading = true
            errorMessage = nil
        }

        defer { Task { @MainActor { isLoading = false } } }

        var components = URLComponents(string: serverUrl.appending("/api/shares"))!
        components.queryItems = [URLQueryItem(name: "serverId", value: "\(serverId)")]

        guard let url = components.url else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        applyToken(to: &request)

        do {
            let (data, _) = try await URLSession.shared.data(for: request)
            let decoded = try JSONDecoder().decode([ShareSummary].self, from: data)
            await MainActor.run {
                shares = decoded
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
