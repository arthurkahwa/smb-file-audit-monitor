import Foundation

/// Status der Ledger-Verifikation.
struct LedgerStatus: Decodable, Sendable {
    let verificationResult: String  // "Passed", "TamperDetected", "Unknown"
    let verifiedOn: Date?
    let digestSource: String?
    let failureDetail: String?
    let nextVerificationOn: Date?
    let enabled: Bool
}

/// ViewModel für die Sicherheitsansicht (Ledger-Integrität).
@MainActor
@Observable
final class SecurityViewModel {
    var ledgerStatus: LedgerStatus?
    var sqlReady: Bool?
    var isLoading = false
    var errorMessage: String?
    var showTamperAlert = false

    /// Server-URL.
    private var serverUrl: String { "" }

    /// Token.
    private var token: String?

    func setToken(_ token: String?) {
        self.token = token
    }

    /// Lädt Ledger-Status und SQL-Readiness.
    func loadStatus() async {
        await MainActor.run {
            isLoading = true
            errorMessage = nil
            showTamperAlert = false
        }
        defer { Task { @MainActor { isLoading = false } } }

        do {
            // Ledger-Status laden.
            if let statusUrl = URL(string: serverUrl.appending("/api/ledger/status")) {
                var request = URLRequest(url: statusUrl)
                applyToken(to: &request)
                let (data, _) = try await URLSession.shared.data(for: request)
                let decoded = try JSONDecoder().decode(LedgerStatus.self, from: data)

                // SQL-Readiness prüfen.
                var healthUrl = URLComponents(string: serverUrl.appending("/api/health"))!
                healthUrl.queryItems = [URLQueryItem(name: "services", value: "sql")]
                if let url = healthUrl.url {
                    var healthRequest = URLRequest(url: url)
                    applyToken(to: &healthRequest)
                    do {
                        let (healthData, _) = try await URLSession.shared.data(for: healthRequest)
                        let healthObj = try JSONDecoder().decode(HealthResponse.self, from: healthData)
                        let sqlOk = healthObj.status == "healthy" || (healthObj.services?["sql"]?.status == "healthy")

                        await MainActor.run {
                            ledgerStatus = decoded
                            sqlReady = sqlOk
                            // Bei TamperDetected: Alarm anzeigen.
                            if decoded.verificationResult == "TamperDetected" {
                                showTamperAlert = true
                            }
                        }
                    } catch {
                        // SQL-Health-Fehler ist kein致命-Fehler für die Anzeige.
                        await MainActor.run {
                            sqlReady = false
                            if decoded.verificationResult == "TamperDetected" {
                                showTamperAlert = true
                            }
                        }
                    }
                } else {
                    await MainActor.run {
                        ledgerStatus = decoded
                        if decoded.verificationResult == "TamperDetected" {
                            showTamperAlert = true
                        }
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

/// Antwort des Health-Endpunkts.
struct HealthResponse: Decodable, Sendable {
    let status: String
    let services: [String: ServiceStatus]?
}

/// Status einer einzelnen Komponente.
struct ServiceStatus: Decodable, Sendable {
    let status: String
}
