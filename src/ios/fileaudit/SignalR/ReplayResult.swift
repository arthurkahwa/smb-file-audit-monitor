import Foundation

/// Ergebnis des Gap-Replay nach einem Reconnect.
struct ReplayResult: Decodable, Sendable {
    let status: String
    let events: [EventDto]
    let latestId: Int64

    /// Ob alle verpassten Zeilen geliefert wurden.
    var isReplayed: Bool { status == "replayed" }
}
