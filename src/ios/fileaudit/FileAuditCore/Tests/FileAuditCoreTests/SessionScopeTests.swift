import Foundation
import Testing
@testable import FileAuditCore

/// Nach einem Sitzungsende dürfen laufende Abrufe weder Zustand noch Offline-Speicher befüllen.
struct CacheWithoutOwnerTests {
    @Test func ohneBesitzerWirdNichtsGespeichert() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "fa-cache-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = OfflineCache(directory: dir)
        let owner = CacheOwner(address: "https://fa.example.local", userName: "anna")
        cache.claim(for: owner)
        cache.clear()
        // Ein verspäteter Schreibversuch nach dem Sitzungsende wird verworfen …
        cache.save([makeEvent(2)], as: "events")
        let afterEnd: [EventDto]? = cache.load("events")
        #expect(afterEnd == nil)
        // … und taucht auch nach erneuter Anmeldung desselben Benutzers nicht auf.
        cache.claim(for: owner)
        let loaded: [EventDto]? = cache.load("events")
        #expect(loaded == nil)
    }
}

/// Hält einen Abruf an, bis der Test ihn freigibt.
actor Gate {
    private var waiting: CheckedContinuation<Void, Never>?
    private var opened = false
    private(set) var entered = false

    func wait() async {
        entered = true
        if opened { return }
        await withCheckedContinuation { waiting = $0 }
    }

    func open() {
        opened = true
        waiting?.resume()
        waiting = nil
    }
}

@MainActor
struct SessionScopeTests {
    private func signedIn() throws -> AuthService {
        let store = MemorySessionStore(Session(address: try ServerAddress("https://fa.example.local"), token: "t",
                                               expiresOn: Date().addingTimeInterval(3600), userName: "anna",
                                               displayName: "Anna", roles: [Roles.auditor]))
        let auth = AuthService(store: store, http: FakeHTTP())
        auth.restore()
        return auth
    }

    @Test func abmeldenWaehrendAbrufVerwirftErgebnis() async throws {
        let auth = try signedIn()
        let gate = Gate()
        let pending = Task { @MainActor in
            try await auth.fetchForCurrentSession { _ in
                await gate.wait()
                return 42
            }
        }
        while !(await gate.entered) { await Task.yield() }
        await auth.signOut()
        await gate.open()

        #expect(try await pending.value == nil)
    }

    @Test func ohneSitzungswechselKommtErgebnis() async throws {
        let auth = try signedIn()
        let value = try await auth.fetchForCurrentSession { _ in 7 }
        #expect(value == 7)
    }

    @Test func ohneSitzungKeinAbruf() async throws {
        let auth = AuthService(store: MemorySessionStore(), http: FakeHTTP())
        let value = try await auth.fetchForCurrentSession { _ in 7 }
        #expect(value == nil)
    }

    @Test func generationWechseltBeiJedemSitzungsende() throws {
        let auth = try signedIn()
        let before = auth.generation
        auth.handleUnauthorized()
        #expect(auth.generation != before)
    }
}
