import Foundation

/// Zusammenfassung der ML-Ergebnisse vom Server.
struct MlSummary: Decodable, Sendable {
    let totalEvents: Int
    let actionCounts: [String: Int]
    let riskDistribution: [String: Int]
    let suspiciousFileCount: Int
    let suspiciousUserCount: Int
    let suspiciousFiles: [SuspiciousItem]
    let suspiciousUsers: [SuspiciousItem]
}

/// Ein verdächtiger Eintrag (Datei oder Benutzer).
struct SuspiciousItem: Decodable, Sendable {
    let id: String
    let displayName: String
    let eventCount: Int
    let maxAnomalyScore: Double
    let riskLevel: String?
}

/// Anomalie-Trend-Datenpunkt.
struct TrendPoint: Decodable, Sendable {
    let timestamp: Date
    let avgAnomalyScore: Double
    let eventCount: Int
}

/// ViewModel für das ML-Insights-Dashboard.
@MainActor
@Observable
final class MLInsightsViewModel {
    var summary: MlSummary?
    var trends: [TrendPoint] = []
    var isLoading = false
    var errorMessage: String?

    /// Server-URL.
    private var serverUrl: String { "" }

    /// Token.
    private var token: String?

    func setToken(_ token: String?) {
        self.token = token
    }

    /// Lädt alle ML-Daten: Zusammenfassung und Trends.
    func loadSummary() async {
        await MainActor.run { isLoading = true; errorMessage = nil }
        defer { Task { @MainActor { isLoading = false } } }

        do {
            // ML-Zusammenfassung laden.
            if let summaryUrl = URL(string: serverUrl.appending("/api/ml/summary")) {
                var summaryRequest = URLRequest(url: summaryUrl)
                applyToken(to: &summaryRequest)
                let (summaryData, _) = try await URLSession.shared.data(for: summaryRequest)
                let decodedSummary = try JSONDecoder().decode(MlSummary.self, from: summaryData)

                // Trends laden (Standard: 24 Stunden).
                var trendUrl = URLComponents(string: serverUrl.appending("/api/ml/trends"))!
                trendUrl.queryItems = [URLQueryItem(name: "hours", value: "24")]
                if let url = trendUrl.url {
                    var trendRequest = URLRequest(url: url)
                    applyToken(to: &trendRequest)
                    let (trendData, _) = try await URLSession.shared.data(for: trendRequest)
                    let decodedTrends = try JSONDecoder().decode([TrendPoint].self, from: trendData)

                    await MainActor.run {
                        summary = decodedSummary
                        trends = decodedTrends
                    }
                }
            }
        } catch {
            await MainActor.run {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func applyToken(to request: inout URLRequest) {
        guard let token else { return }
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    }
}
