import Foundation
#if canImport(Network)
import Network
#endif

/// Überwacht die Netzwerkverfügbarkeit mit NWPathMonitor.
@MainActor
final class NetworkMonitor {
    static let shared = NetworkMonitor()

    /// Ob das Netzwerk erreichbar ist.
    var isReachable: Bool {
        #if canImport(Network)
        return latestPath?.isConstrainedPath == true || latestPath?.isAvailable == true
        #else
        return true
        #endif
    }

    /// Callback bei Verfügbarkeitsänderung.
    var onReachabilityChanged: ((Bool) -> Void)?

    #if canImport(Network)
    private let monitor = NWPathMonitor()
    private var latestPath: NWPath?
    private let worker = NWWorkerQueue(label: "folderwatcher.network")

    private init() {
        monitor.pathUpdateHandler = { path in
            let reachable = path.isAvailable || path.isConstrainedPath
            self.onReachabilityChanged?(reachable)
        }

        monitor.start(queue: worker)
    }
    #else
    private init() {}
    #endif

    /// Stoppt die Überwachung.
    func stop() {
        #if canImport(Network)
        monitor.cancel()
        #endif
    }
}
