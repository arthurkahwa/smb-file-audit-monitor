import Foundation

/// Antwort der WebApp beim JWT-Login (tokenType immer "Bearer").
struct TokenResponse: Decodable, Sendable {
    let accessToken: String
    let expiresIn: Int      // Sekunden bis Ablauf
    let tokenType: String

    /// Ablaufzeitpunkt UTC.
    var expiresOn: Date {
        Date().addingTimeInterval(Double(expiresIn))
    }
}
