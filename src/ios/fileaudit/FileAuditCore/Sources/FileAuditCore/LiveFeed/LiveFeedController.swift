import Foundation
import Observation

/// Signal aus dem Live-Hub, bereits typisiert.
public enum FeedSignal: Sendable {
    case event(EventDto)
    case tamper(LedgerVerificationDto)
    case verified(LedgerVerificationDto)
    case closed((any Error)?)
}

/// Live-Quelle (App: `HubAuditFeed` über SignalR).
public protocol AuditFeed: Sendable {
    func connect() async throws -> AsyncStream<FeedSignal>
    func subscribeToAll() async throws
    func resume(after lastSeenId: Int64) async throws -> ReplayResult
    func disconnect() async
}

/// Lädt die neuesten Ereignisse über REST (Erstbefüllung und Neuladen nach `refetch`).
public protocol EventLoading: Sendable {
    func latest(limit: Int) async throws -> [EventDto]
}

/// Verbindungszustand für die LIVE-Anzeige.
public enum FeedState: Equatable, Sendable {
    case stopped
    case connecting
    case live
    case reconnecting
}

/// Steuert den Live-Feed: REST-Erstbefüllung, Hub-Abo, Gap-Replay nach jedem (Re-)Connect, Reconnect mit Backoff.
/// Ablauf je Verbindung: verbinden → `SubscribeToAll` → `Resume(lastSeenId)`; so geht zwischen REST-Stand,
/// Abbruch und neuem Abo kein Ereignis verloren (Duplikate werden über die Ledger-Id verworfen).
@MainActor
@Observable
public final class LiveFeedController {
    public private(set) var state: FeedState = .stopped
    public private(set) var store: LiveFeedStore
    /// Offener Manipulationsalarm (Vollbild, bis bestätigt).
    public private(set) var tamperAlert: LedgerVerificationDto?
    /// Letzte erfolgreiche Routineprüfung über den Hub.
    public private(set) var lastVerification: LedgerVerificationDto?
    /// Letzter Verbindungsfehler (Anzeige im Offline-Hinweis).
    public private(set) var lastError: String?

    @ObservationIgnored private let feed: any AuditFeed
    @ObservationIgnored private let loader: any EventLoading
    @ObservationIgnored private let sleep: @Sendable (Duration) async throws -> Void
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private let onUnauthorized: (@MainActor () -> Void)?

    /// - Parameter onUnauthorized: Token abgewiesen (401 bei REST oder Negotiate) – Sitzung beenden.
    public init(feed: any AuditFeed, loader: any EventLoading, cached: [EventDto] = [], capacity: Int = 200,
                sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) },
                onUnauthorized: (@MainActor () -> Void)? = nil) {
        self.feed = feed
        self.loader = loader
        self.sleep = sleep
        self.onUnauthorized = onUnauthorized
        self.store = LiveFeedStore(capacity: capacity, events: cached)
    }

    /// Wartezeit vor dem n-ten Wiederholungsversuch (wie SignalR-Standard: 0, 2, 10, 30 s, danach 30 s).
    public nonisolated static func retryDelay(_ attempt: Int) -> Int {
        [0, 2, 10, 30][min(attempt, 3)]
    }

    public func start() {
        guard task == nil else { return }
        state = .connecting
        task = Task { [weak self] in await self?.run() }
    }

    public func stop() {
        task?.cancel()
        task = nil
        state = .stopped
        let feed = feed
        Task { await feed.disconnect() }
    }

    /// Sofortiger neuer Versuch (z. B. Netz wieder da, Pull-to-Refresh).
    public func reconnectNow() {
        guard task != nil else { return }
        // Kein separates disconnect(): es könnte nach dem neuen connect() laufen und die frische Verbindung beenden.
        // `AuditFeed.connect()` schließt eine bestehende Verbindung selbst.
        task?.cancel()
        task = nil
        start()
    }

    public func acknowledgeTamperAlert() {
        tamperAlert = nil
    }

    // MARK: - Ablauf

    private func run() async {
        var attempt = 0
        var initialLoaded = !store.events.isEmpty && store.lastSeenId > 0
        while !Task.isCancelled {
            do {
                if !initialLoaded {
                    store.replace(with: try await loader.latest(limit: store.capacity))
                    initialLoaded = true
                }
                let stream = try await feed.connect()
                try await feed.subscribeToAll()
                try await catchUp()
                state = .live
                lastError = nil
                attempt = 0
                for await signal in stream {
                    if Task.isCancelled { return }
                    if case let .closed(error) = signal {
                        lastError = error?.localizedDescription
                        break
                    }
                    apply(signal)
                }
            } catch is CancellationError {
                return
            } catch {
                lastError = error.localizedDescription
                if case APIError.unauthorized = error {
                    onUnauthorized?()
                }
            }
            if Task.isCancelled { return }
            state = .reconnecting
            await feed.disconnect()
            do {
                try await sleep(.seconds(Self.retryDelay(attempt)))
            } catch {
                return
            }
            attempt += 1
        }
    }

    private func catchUp() async throws {
        let result = try await feed.resume(after: store.lastSeenId)
        switch result.status {
        case .replayed:
            store.merge(result.events)
        case .refetch:
            store.replace(with: try await loader.latest(limit: store.capacity))
        }
    }

    private func apply(_ signal: FeedSignal) {
        switch signal {
        case let .event(event): store.insert(event)
        case let .tamper(result): tamperAlert = result
        case let .verified(result): lastVerification = result
        case .closed: break
        }
    }
}
