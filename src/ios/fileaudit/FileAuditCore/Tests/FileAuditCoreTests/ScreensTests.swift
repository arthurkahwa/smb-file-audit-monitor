import Foundation
import Testing
@testable import FileAuditCore

/// Verträge und Ableitungen der übrigen Ansichten (Server, Freigaben, Ereignisprotokoll, ML, Sicherheit).
struct ScreenContractTests {
    @Test func server() throws {
        let json = """
        [{"id":1,"displayName":"Dateiserver 1","machineName":"FS01","status":"Offline","lastHeartbeatOn":null,
          "watcherVersion":"1.0.0","lastScrubOn":"2026-12-02T03:00:00Z","shareCount":2,"auditProblemCount":1,
          "enableFileShareAuditing":true}]
        """
        let servers = try JSONDecoder.fileAudit.decode([ServerDto].self, from: Data(json.utf8))
        #expect(servers[0].status == .offline)
        #expect(servers[0].lastHeartbeatOn == nil)
        #expect(ServerDto.anyOffline(servers))
    }

    @Test func unbekannterServerstatusBleibtLesbar() throws {
        let json = #"{"id":1,"displayName":"a","machineName":"b","status":"Wartung","lastHeartbeatOn":null,"watcherVersion":null,"lastScrubOn":null,"shareCount":0,"auditProblemCount":0,"enableFileShareAuditing":false}"#
        let s = try JSONDecoder.fileAudit.decode(ServerDto.self, from: Data(json.utf8))
        #expect(s.status == .unknown("Wartung"))
        #expect(!ServerDto.anyOffline([s]))
    }

    @Test func freigabe() throws {
        let json = """
        {"id":3,"serverId":1,"serverName":"FS01","uncPath":"\\\\\\\\FS01\\\\Projekte","displayName":"Projekte","isEnabled":true,
         "unresolved":false,"includeSubdirectories":true,"enableReadAuditing":false,"lastEventOn":null,
         "coverageOn":"2026-12-02T10:00:00.1234567+00:00","audit":{"state":"FileShareAuditPolicyMissing","severity":"Warning","checkedOn":null}}
        """
        let share = try JSONDecoder.fileAudit.decode(ShareDto.self, from: Data(json.utf8))
        #expect(share.uncPath == #"\\FS01\Projekte"#)
        #expect(share.audit.severity == "Warning")
        #expect(share.coverageOn != nil)
    }

    @Test func freigabenNachServerGruppiert() throws {
        let a = ShareDto.sample(id: 1, serverId: 2, serverName: "FS02", name: "B")
        let b = ShareDto.sample(id: 2, serverId: 1, serverName: "FS01", name: "Z")
        let c = ShareDto.sample(id: 3, serverId: 1, serverName: "FS01", name: "A")
        let groups = ShareDto.groupedByServer([a, b, c])
        #expect(groups.map(\.serverName) == ["FS01", "FS02"])
        #expect(groups[0].shares.map(\.displayName) == ["A", "Z"])
    }

    @Test func aenderungenNurGesetzteFelder() throws {
        let body = try JSONEncoder.fileAudit.encode(UpdateShareDto(isEnabled: false))
        #expect(String(decoding: body, as: UTF8.self) == #"{"isEnabled":false}"#)
        let server = try JSONEncoder.fileAudit.encode(UpdateServerDto(isEnabled: true))
        #expect(String(decoding: server, as: UTF8.self) == #"{"isEnabled":true}"#)
    }

    @Test func mlZusammenfassung() throws {
        let json = """
        {"todayCount":120,"suspiciousCount":4,"highRiskCount":2,"serversOnline":1,
         "byAction":{"Update":80,"Create":30,"Delete":10},"byRisk":{"Low":100,"High":2,"Medium":18},
         "byServer":[{"id":1,"name":"FS01","eventCount":120,"suspiciousCount":4}]}
        """
        let s = try JSONDecoder.fileAudit.decode(MlSummary.self, from: Data(json.utf8))
        // Feste Reihenfolge für Diagramme und Legende
        #expect(s.riskSlices.map(\.label) == ["Low", "Medium", "High", "Critical"])
        #expect(s.riskSlices.map(\.count) == [100, 18, 2, 0])
        #expect(s.actionBars.map(\.label) == ["Create", "Update", "Delete"])
        #expect(s.byServer.first?.suspiciousCount == 4)
    }

    @Test func trendsUndTops() throws {
        let trends = try JSONDecoder.fileAudit.decode([TrendPoint].self, from: Data(#"[{"hour":"2026-12-02T10:00:00+00:00","total":5,"suspicious":1,"highRisk":0}]"#.utf8))
        #expect(trends[0].total == 5)
        let risky = try JSONDecoder.fileAudit.decode([RiskyFile].self, from: Data(#"[{"filePath":"x","subjectId":7,"score":0.93,"riskLevel":"Critical"}]"#.utf8))
        #expect(risky[0].riskLevel == "Critical")
        let users = try JSONDecoder.fileAudit.decode([TopUser].self, from: Data(#"[{"subjectId":7,"count":12,"avgScore":0.81}]"#.utf8))
        #expect(users[0].avgScore == 0.81)
    }

    @Test(arguments: [(TrendRange.day, 24), (.twoDays, 48), (.week, 168)])
    func zeitraeume(range: TrendRange, hours: Int) {
        #expect(range.hours == hours)
    }

    @Test func ledgerStatusUndHistorie() throws {
        let status = try JSONDecoder.fileAudit.decode(LedgerStatusDto.self, from: Data("""
        {"lastResult":"TamperDetected","lastVerifiedOn":"2026-12-02T10:00:00.123","digestSource":"WORM",
         "lastFailureDetail":"Hash weicht ab","nextScheduledVerification":null,"configured":true}
        """.utf8))
        #expect(status.result == .tamperDetected)
        let history = try JSONDecoder.fileAudit.decode(LedgerHistoryDto.self, from: Data("""
        {"items":[{"succeeded":true,"verifiedOn":"2026-12-02T04:00:00","triggerType":"Scheduled","digestSource":null,"failureDetail":null,"durationMs":40}],
         "page":1,"pageSize":20,"total":1}
        """.utf8))
        #expect(history.items.count == 1)
        let display = try JSONDecoder.fileAudit.decode(EventDisplayDto.self, from: Data(#"{"anomalyScoreThreshold":0.7}"#.utf8))
        #expect(display.anomalyScoreThreshold == 0.7)
    }
}

struct EventLogQueryTests {
    @Test func leererFilterNurSeitengroesse() {
        #expect(EventLogQuery().queryItems.map(\.description) == ["pageSize=50"])
    }

    @Test func alleFelder() {
        var q = EventLogQuery()
        q.serverId = 1
        q.shareId = 3
        q.action = "Delete"
        q.attribution = "Matched"
        q.from = Date(timeIntervalSince1970: 1_800_000_000)
        q.to = Date(timeIntervalSince1970: 1_800_003_600)
        q.subjectId = 9
        q.pageSize = 500
        let items = q.queryItems(before: 77)
        let dict = Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
        #expect(dict["serverId"] == "1")
        #expect(dict["shareId"] == "3")
        #expect(dict["action"] == "Delete")
        #expect(dict["attribution"] == "Matched")
        #expect(dict["from"] == "2027-01-15T08:00:00Z")
        #expect(dict["to"] == "2027-01-15T09:00:00Z")
        #expect(dict["subjectId"] == "9")
        #expect(dict["before"] == "77")
        #expect(dict["pageSize"] == "200")
    }
}

struct OfflineCacheTests {
    @Test func speichertUndLaedt() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "fa-cache-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = OfflineCache(directory: dir)
        cache.claim(for: CacheOwner(address: "https://fa.example.local", userName: "anna"))
        let events = [makeEvent(2), makeEvent(1)]

        cache.save(events, as: "events")
        let loaded: [EventDto]? = cache.load("events")

        #expect(loaded == events)
        #expect(cache.savedOn("events") != nil)
        let missing: [EventDto]? = cache.load("nichts")
        #expect(missing == nil)
    }

    @Test func andererBenutzerSiehtKeineFremdenDaten() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "fa-cache-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = OfflineCache(directory: dir)
        let anna = CacheOwner(address: "https://fa.example.local", userName: "anna")
        let bert = CacheOwner(address: "https://fa.example.local", userName: "bert")

        cache.claim(for: anna)
        cache.save([makeEvent(1)], as: "events")
        cache.claim(for: anna)
        let same: [EventDto]? = cache.load("events")
        #expect(same?.count == 1)

        cache.claim(for: bert)
        let other: [EventDto]? = cache.load("events")
        #expect(other == nil)
    }

    @Test func andererServerVerwirftStand() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "fa-cache-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = OfflineCache(directory: dir)
        cache.claim(for: CacheOwner(address: "https://lab.example.local", userName: "anna"))
        cache.save([makeEvent(1)], as: "events")
        cache.claim(for: CacheOwner(address: "https://prod.example.local", userName: "anna"))
        let loaded: [EventDto]? = cache.load("events")
        #expect(loaded == nil)
    }

    @Test func ohneBesitzerWirdVerworfen() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "fa-cache-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = OfflineCache(directory: dir)
        cache.save([makeEvent(1)], as: "events")
        cache.claim(for: CacheOwner(address: "https://fa.example.local", userName: "anna"))
        let loaded: [EventDto]? = cache.load("events")
        #expect(loaded == nil)
    }

    @Test func leerenLoeschtAlles() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "fa-cache-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = OfflineCache(directory: dir)
        cache.save([makeEvent(1)], as: "events")
        cache.clear()
        let loaded: [EventDto]? = cache.load("events")
        #expect(loaded == nil)
    }
}

extension ShareDto {
    static func sample(id: Int, serverId: Int, serverName: String, name: String) -> ShareDto {
        ShareDto(id: id, serverId: serverId, serverName: serverName, uncPath: #"\\\#(serverName)\\#(name)"#, displayName: name,
                 isEnabled: true, unresolved: false, includeSubdirectories: true, enableReadAuditing: false,
                 lastEventOn: nil, coverageOn: nil, audit: AuditStatusDto(state: "Ok", severity: "None", checkedOn: nil))
    }
}
