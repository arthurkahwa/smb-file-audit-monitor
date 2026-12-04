import Network
import Observation

/// Netzstatus des Geräts (für den Offline-Hinweis und den sofortigen Reconnect bei Rückkehr des Netzes).
@MainActor
@Observable
final class NetworkMonitor {
    private(set) var isReachable = true

    @ObservationIgnored private let monitor = NWPathMonitor()
    @ObservationIgnored var onReachable: (@MainActor () -> Void)?

    init() {
        monitor.pathUpdateHandler = { [weak self] path in
            let reachable = path.status == .satisfied
            Task { @MainActor in self?.update(reachable) }
        }
        monitor.start(queue: DispatchQueue(label: "FileAudit.NetworkMonitor"))
    }

    private func update(_ reachable: Bool) {
        let cameBack = reachable && !isReachable
        isReachable = reachable
        if cameBack { onReachable?() }
    }
}
