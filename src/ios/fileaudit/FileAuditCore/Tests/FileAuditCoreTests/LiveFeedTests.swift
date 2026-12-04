import Foundation
import Testing
@testable import FileAuditCore

func makeEvent(_ id: Int64, server: Int = 1, share: Int = 1, action: String = "Update",
               risk: String? = nil, suspicious: Bool? = nil) -> EventDto {
    EventDto(id: id, timestamp: Date(timeIntervalSince1970: 1_800_000_000 + Double(id)), action: action,
             filePath: #"\\fs\s\f\#(id).txt"#, pathTruncated: false, oldFilePath: nil,
             serverId: server, serverName: "FS0\(server)", shareId: share, shareName: "S\(share)",
             attributionState: "Matched", correlationConfidence: 1, subjectId: 9,
             riskLevel: risk, anomalyScore: risk == nil ? nil : 0.5, isSuspicious: suspicious)
}

struct LiveFeedStoreTests {
    @Test func neuesteZuerstOhneDoppelte() {
        var store = LiveFeedStore(capacity: 3)
        store.insert(makeEvent(1))
        store.insert(makeEvent(3))
        store.insert(makeEvent(2))
        store.insert(makeEvent(3))
        #expect(store.events.map(\.id) == [3, 2, 1])
        #expect(store.lastSeenId == 3)
    }

    @Test func kapazitaetKapptAelteste() {
        var store = LiveFeedStore(capacity: 3)
        store.merge((1...5).map { makeEvent($0) })
        #expect(store.events.map(\.id) == [5, 4, 3])
        #expect(store.lastSeenId == 5)
    }

    @Test func ersetzenSetztPositionNeu() {
        var store = LiveFeedStore(capacity: 10)
        store.merge([makeEvent(8)])
        store.replace(with: [makeEvent(2), makeEvent(4)])
        #expect(store.events.map(\.id) == [4, 2])
        #expect(store.lastSeenId == 4)
    }

    @Test func filter() {
        var store = LiveFeedStore(capacity: 10)
        store.merge([
            makeEvent(1, server: 1, share: 1, action: "Create"),
            makeEvent(2, server: 2, share: 5, action: "Delete", risk: "High", suspicious: true),
            makeEvent(3, server: 2, share: 6, action: "Update", risk: "Medium", suspicious: false),
            makeEvent(4, server: 1, share: 2, action: "Rename", risk: "Critical", suspicious: true),
        ])
        #expect(store.filtered(LiveFeedFilter(serverId: 2)).map(\.id) == [3, 2])
        #expect(store.filtered(LiveFeedFilter(serverId: 2, shareId: 6)).map(\.id) == [3])
        #expect(store.filtered(LiveFeedFilter(action: "Create")).map(\.id) == [1])
        #expect(store.filtered(LiveFeedFilter(risk: .suspicious)).map(\.id) == [4, 2])
        #expect(store.filtered(LiveFeedFilter(risk: .highRisk)).map(\.id) == [4, 2])
        #expect(store.filtered(LiveFeedFilter()).count == 4)
    }

    @Test func volumenJeIntervall() {
        let now = Date(timeIntervalSince1970: 1_800_003_600)
        var store = LiveFeedStore(capacity: 10)
        store.merge([makeEvent(1), makeEvent(2), makeEvent(3_000, suspicious: true)])
        let buckets = store.volume(endingAt: now, span: 3600, bucket: 600)
        #expect(buckets.count == 6)
        #expect(buckets.first?.total == 2)
        #expect(buckets.reduce(0) { $0 + $1.total } == 3)
        #expect(buckets.reduce(0) { $0 + $1.suspicious } == 1)
    }
}

/// Feed-Attrappe: Tests steuern Ereignisse, Abbrüche und Replay-Antworten.
actor FakeFeed: AuditFeed {
    private(set) var connects = 0
    private(set) var subscribes = 0
    private(set) var resumes: [Int64] = []
    private var replays: [ReplayResult] = []
    private var connectFailures = 0
    private var continuation: AsyncStream<FeedSignal>.Continuation?

    func queueReplay(_ r: ReplayResult) { replays.append(r) }
    func failNextConnects(_ n: Int) { connectFailures = n }

    func connect() async throws -> AsyncStream<FeedSignal> {
        connects += 1
        if connectFailures > 0 {
            connectFailures -= 1
            throw URLError(.cannotConnectToHost)
        }
        let (stream, continuation) = AsyncStream<FeedSignal>.makeStream()
        self.continuation = continuation
        return stream
    }

    func subscribeToAll() async throws { subscribes += 1 }

    func resume(after lastSeenId: Int64) async throws -> ReplayResult {
        resumes.append(lastSeenId)
        return replays.isEmpty ? ReplayResult(status: .replayed, events: [], latestId: lastSeenId) : replays.removeFirst()
    }

    func emit(_ signal: FeedSignal) { continuation?.yield(signal) }

    func dropConnection() {
        continuation?.yield(.closed(nil))
        continuation?.finish()
    }

    func disconnect() async { continuation?.finish() }
}

actor FakeLoader: EventLoading {
    var pages: [[EventDto]]
    private(set) var calls = 0
    init(_ pages: [[EventDto]]) { self.pages = pages }
    func latest(limit: Int) async throws -> [EventDto] {
        calls += 1
        return pages.count > 1 ? pages.removeFirst() : pages.first ?? []
    }
}

@MainActor
struct LiveFeedControllerTests {
    private func waitUntil(_ condition: @MainActor () async -> Bool) async throws {
        for _ in 0..<200 {
            if await condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        Issue.record("Bedingung nicht erreicht")
    }

    @Test func startLaedtRestUndSchliesstLueckePerResume() async throws {
        let feed = FakeFeed()
        await feed.queueReplay(ReplayResult(status: .replayed, events: [makeEvent(4)], latestId: 4))
        let loader = FakeLoader([[makeEvent(3), makeEvent(2), makeEvent(1)]])
        let controller = LiveFeedController(feed: feed, loader: loader, sleep: { _ in })

        controller.start()
        try await waitUntil { controller.state == .live }

        #expect(controller.store.events.map(\.id) == [4, 3, 2, 1])
        #expect(await feed.subscribes == 1)
        #expect(await feed.resumes == [3])
        controller.stop()
    }

    @Test func liveEreignisseOhneDoppelte() async throws {
        let feed = FakeFeed()
        let controller = LiveFeedController(feed: feed, loader: FakeLoader([[makeEvent(1)]]), sleep: { _ in })
        controller.start()
        try await waitUntil { controller.state == .live }

        await feed.emit(.event(makeEvent(2)))
        await feed.emit(.event(makeEvent(2)))
        try await waitUntil { controller.store.events.count == 2 }

        #expect(controller.store.events.map(\.id) == [2, 1])
        controller.stop()
    }

    @Test func reconnectOhneDatenverlust() async throws {
        let feed = FakeFeed()
        let controller = LiveFeedController(feed: feed, loader: FakeLoader([[makeEvent(1)]]), sleep: { _ in })
        controller.start()
        try await waitUntil { controller.state == .live }
        await feed.emit(.event(makeEvent(2)))
        try await waitUntil { controller.store.lastSeenId == 2 }

        // Während der Unterbrechung verpasste Ereignisse 3 und 4 kommen per Replay
        await feed.queueReplay(ReplayResult(status: .replayed, events: [makeEvent(3), makeEvent(4)], latestId: 4))
        await feed.failNextConnects(2)
        await feed.dropConnection()

        try await waitUntil { await feed.connects == 4 && controller.state == .live }
        #expect(controller.store.events.map(\.id) == [4, 3, 2, 1])
        #expect(await feed.resumes.last == 2)
        #expect(await feed.subscribes == 2)
        controller.stop()
    }

    @Test func refetchLaedtUeberRestNeu() async throws {
        let feed = FakeFeed()
        await feed.queueReplay(ReplayResult(status: .refetch, events: [], latestId: 900))
        let loader = FakeLoader([[makeEvent(1)], [makeEvent(900), makeEvent(899)]])
        let controller = LiveFeedController(feed: feed, loader: loader, sleep: { _ in })

        controller.start()
        try await waitUntil { controller.state == .live && controller.store.lastSeenId == 900 }

        #expect(controller.store.events.map(\.id) == [900, 899])
        #expect(await loader.calls == 2)
        controller.stop()
    }

    @Test func manipulationsalarmWirdGemeldet() async throws {
        let feed = FakeFeed()
        let controller = LiveFeedController(feed: feed, loader: FakeLoader([[]]), sleep: { _ in })
        controller.start()
        try await waitUntil { controller.state == .live }

        let alarm = LedgerVerificationDto(succeeded: false, verifiedOn: Date(timeIntervalSince1970: 1_800_000_000),
                                          triggerType: "Scheduled", digestSource: "WORM", failureDetail: "Hash weicht ab", durationMs: 12)
        await feed.emit(.tamper(alarm))
        try await waitUntil { controller.tamperAlert != nil }

        #expect(controller.tamperAlert == alarm)
        controller.acknowledgeTamperAlert()
        #expect(controller.tamperAlert == nil)
        controller.stop()
    }

    @Test func fehlschlagHaeltZustandReconnecting() async throws {
        let feed = FakeFeed()
        await feed.failNextConnects(100)
        let controller = LiveFeedController(feed: feed, loader: FakeLoader([[]]), sleep: { _ in try await Task.sleep(for: .milliseconds(5)) })
        controller.start()
        try await waitUntil { await feed.connects >= 3 }
        #expect(controller.state == .reconnecting)
        controller.stop()
        #expect(controller.state == .stopped)
    }

    @Test func abgewiesenesTokenMeldetAb() async throws {
        let feed = FakeFeed()
        await feed.failNextConnects(0)
        let loader = UnauthorizedLoader()
        var signedOut = false
        let controller = LiveFeedController(feed: feed, loader: loader, sleep: { _ in try await Task.sleep(for: .milliseconds(5)) },
                                            onUnauthorized: { signedOut = true })
        controller.start()
        try await waitUntil { signedOut }
        controller.stop()
    }

    @Test func wartezeitenSteigenBisDreissigSekunden() {
        #expect((0..<6).map(LiveFeedController.retryDelay) == [0, 2, 10, 30, 30, 30])
    }
}

struct UnauthorizedLoader: EventLoading {
    func latest(limit: Int) async throws -> [EventDto] { throw APIError.unauthorized }
}
