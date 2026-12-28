import FileAuditCore
import Foundation
import Observation

/// Zentraler Zustand der App: Sitzung, Live-Feed, Auswahllisten, Serverzustand, Netz und Offline-Speicher.
@MainActor
@Observable
final class AppModel {
    let auth: AuthService
    let network = NetworkMonitor()
    let cache = OfflineCache.standard
    private(set) var feed: LiveFeedController?
    private(set) var lookups = EventLookups(servers: [], shares: [])
    /// Benutzer-Auswahl für den Filter (Klarnamen); bewusst nicht im Offline-Speicher abgelegt.
    private(set) var subjects: [SubjectLookupItem] = []
    /// Letzter bekannter Serverzustand (für den roten Hinweis „Server offline“).
    private(set) var servers: [ServerDto] = []

    @ObservationIgnored private let http: any HTTPTransport
    @ObservationIgnored private let sockets: any WebSocketFactory
    @ObservationIgnored private var backgroundTask: Task<Void, Never>?

    init(http: any HTTPTransport = URLSession(configuration: .ephemeral),
         sockets: any WebSocketFactory = URLSessionWebSocketFactory(session: URLSession(configuration: .ephemeral))) {
        self.http = http
        self.sockets = sockets
        auth = AuthService(store: KeychainSessionStore(), http: http)
        auth.restore()
        network.onReachable = { [weak self] in self?.feed?.reconnectNow() }
    }

    var session: Session? { auth.session }
    var isAdmin: Bool { auth.session?.isAdmin ?? false }

    /// Startet bzw. beendet Live-Feed und Hintergrundaufgaben passend zur Sitzung.
    func sessionChanged() {
        guard let session = auth.session else {
            feed?.stop()
            feed = nil
            backgroundTask?.cancel()
            backgroundTask = nil
            // Jedes Sitzungsende (Abmelden, Ablauf, Widerruf) löscht die Audit-Daten auf dem Gerät (DSGVO).
            cache.clear()
            lookups = EventLookups(servers: [], shares: [])
            subjects = []
            servers = []
            return
        }
        guard feed == nil else { return }

        // Offline-Stand gehört genau einem Benutzer an genau einer Web-App: sonst vorher verwerfen.
        cache.claim(for: CacheOwner(address: session.address.displayString, userName: session.userName))

        let auth = auth
        let hub = HubAuditFeed(address: session.address, http: http, sockets: sockets,
                               token: { await auth.currentToken })
        let loader = RESTEventLoader(client: { await auth.client() })
        // Zuletzt gespeicherte Ereignisse sofort zeigen; Resume(lastSeenId) füllt danach die Lücke.
        let cached: [EventDto] = cache.load(CacheKeys.events) ?? []
        let controller = LiveFeedController(feed: hub, loader: loader, cached: cached,
                                            onUnauthorized: { auth.handleUnauthorized() })
        feed = controller
        controller.start()
        // Nie Daten einer früheren Sitzung übernehmen: nur der (benutzergebundene) Offline-Stand oder leer.
        lookups = cache.load(CacheKeys.lookups) ?? EventLookups(servers: [], shares: [])
        servers = cache.load(CacheKeys.servers) ?? []
        subjects = []

        // Token-Erneuerung (minütliche Prüfung), Serverzustand alle 30 s, Feed-Puffer sichern.
        backgroundTask = Task { [weak self] in
            var tick = 0
            while !Task.isCancelled {
                guard let self else { return }
                await self.auth.refreshIfNeeded()
                if tick % 2 == 0 { await self.loadServers() }
                self.persistFeed()
                tick += 1
                try? await Task.sleep(for: .seconds(30))
            }
        }
        Task { await loadLookups() }
    }

    func loadLookups() async {
        guard let fresh: EventLookups = try? await auth.fetchForCurrentSession({ try await $0.get("/api/events/lookups") }) else { return }
        lookups = fresh
        cache.save(fresh, as: CacheKeys.lookups)
        if let names: [SubjectLookupItem] = try? await auth.fetchForCurrentSession({ try await $0.get("/api/events/subjects") }) {
            subjects = names
        }
    }

    func loadServers() async {
        guard let fresh: [ServerDto] = try? await auth.fetchForCurrentSession({ try await $0.get("/api/servers") }) else { return }
        updateServers(fresh)
    }

    func updateServers(_ fresh: [ServerDto]) {
        servers = fresh
        cache.save(fresh, as: CacheKeys.servers)
    }

    /// Sichert den Live-Puffer für den nächsten Start bzw. die Offline-Anzeige.
    func persistFeed() {
        guard let events = feed?.store.events, !events.isEmpty else { return }
        cache.save(events, as: CacheKeys.events)
    }

    /// Abmelden: Token widerrufen; `sessionChanged()` löscht den Offline-Speicher.
    func signOut() async {
        await auth.signOut()
        sessionChanged()
    }
}

/// Schlüssel des Offline-Speichers.
enum CacheKeys {
    static let events = "events"
    static let lookups = "lookups"
    static let servers = "servers"
    static let shares = "shares"
    static let mlSummary = "ml-summary"
    static let ledgerStatus = "ledger-status"
}
