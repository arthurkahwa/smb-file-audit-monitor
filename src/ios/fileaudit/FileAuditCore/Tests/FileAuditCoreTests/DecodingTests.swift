import Foundation
import Testing
@testable import FileAuditCore

/// JSON-Verträge der Web-App (System.Text.Json, camelCase) – Beispiele wie vom Server geliefert.
struct DecodingTests {
    private func date(_ y: Int, _ mo: Int, _ d: Int, _ h: Int, _ mi: Int, _ s: Int, ms: Int = 0) -> Date {
        var c = DateComponents()
        (c.year, c.month, c.day, c.hour, c.minute, c.second) = (y, mo, d, h, mi, s)
        c.timeZone = TimeZone(identifier: "UTC")
        return Calendar(identifier: .gregorian).date(from: c)!.addingTimeInterval(Double(ms) / 1000)
    }

    @Test(arguments: [
        ("2026-12-02T10:11:12.1234567+00:00", 123),
        ("2026-12-02T11:11:12.1234567+01:00", 123),
        ("2026-12-02T10:11:12Z", 0),
        ("2026-12-02T10:11:12.5Z", 500),
        // DateTime ohne Zone (SQL, Kind=Unspecified) gilt als UTC
        ("2026-12-02T10:11:12.123", 123),
        ("2026-12-02T10:11:12", 0),
    ])
    func zeitstempel(text: String, ms: Int) throws {
        let parsed = try #require(ISODate.parse(text))
        #expect(abs(parsed.timeIntervalSince(date(2026, 12, 2, 10, 11, 12, ms: ms))) < 0.001)
    }

    @Test func ungueltigerZeitstempel() {
        #expect(ISODate.parse("gestern") == nil)
        #expect(ISODate.parse("2026-13-02T10:11:12Z") == nil)
    }

    @Test func eventDto() throws {
        let json = """
        {"id":42,"timestamp":"2026-12-02T10:11:12.1234567+00:00","action":"Rename","filePath":"\\\\\\\\fs\\\\proj\\\\b.dwg",
         "pathTruncated":false,"oldFilePath":"\\\\\\\\fs\\\\proj\\\\a.dwg","serverId":1,"serverName":"FS01","shareId":3,
         "shareName":"Projekte","attributionState":"Matched","correlationConfidence":0.97,"subjectId":7,
         "riskLevel":"High","anomalyScore":0.91,"isSuspicious":true}
        """
        let e = try JSONDecoder.fileAudit.decode(EventDto.self, from: Data(json.utf8))
        #expect(e.id == 42)
        #expect(e.action == "Rename")
        #expect(e.filePath == #"\\fs\proj\b.dwg"#)
        #expect(e.oldFilePath == #"\\fs\proj\a.dwg"#)
        #expect(e.riskLevel == "High")
        #expect(e.isSuspicious == true)
        #expect(abs(e.timestamp.timeIntervalSince(date(2026, 12, 2, 10, 11, 12, ms: 123)) - 0.0004567) < 0.000_01)
    }

    @Test func eventDtoOhneMlBewertung() throws {
        let json = """
        {"id":1,"timestamp":"2026-12-02T10:11:12Z","action":"Create","filePath":"x","pathTruncated":true,"oldFilePath":null,
         "serverId":1,"serverName":"FS01","shareId":1,"shareName":"S","attributionState":"NoSubject",
         "correlationConfidence":0,"subjectId":0,"riskLevel":null,"anomalyScore":null,"isSuspicious":null}
        """
        let e = try JSONDecoder.fileAudit.decode(EventDto.self, from: Data(json.utf8))
        #expect(e.riskLevel == nil)
        #expect(e.anomalyScore == nil)
        #expect(e.isSuspicious == nil)
    }

    @Test func tokenAntwort() throws {
        let json = #"{"token":"abc.def.ghi","expiresOn":"2026-12-02T18:00:00+00:00","displayName":"Anna Muster"}"#
        let t = try JSONDecoder.fileAudit.decode(TokenResponse.self, from: Data(json.utf8))
        #expect(t.token == "abc.def.ghi")
        #expect(t.displayName == "Anna Muster")
        #expect(t.expiresOn == date(2026, 12, 2, 18, 0, 0))
    }

    @Test func replayErgebnis() throws {
        let json = #"{"status":"refetch","events":[],"latestId":99}"#
        let r = try JSONDecoder.fileAudit.decode(ReplayResult.self, from: Data(json.utf8))
        #expect(r.status == .refetch)
        #expect(r.latestId == 99)
    }

    @Test func ereignisSeite() throws {
        let json = #"{"items":[],"nextCursor":null}"#
        let p = try JSONDecoder.fileAudit.decode(EventPage.self, from: Data(json.utf8))
        #expect(p.items.isEmpty)
        #expect(p.nextCursor == nil)
    }

    @Test func auswahllisten() throws {
        let json = #"{"servers":[{"id":1,"name":"FS01"}],"shares":[{"id":3,"name":"Projekte","serverId":1}]}"#
        let l = try JSONDecoder.fileAudit.decode(EventLookups.self, from: Data(json.utf8))
        #expect(l.servers.first?.name == "FS01")
        #expect(l.shares.first?.serverId == 1)
    }

    @Test func benutzer() throws {
        let json = #"{"name":"anna","roles":["FileAuditAdmins","SecurityAuditors"]}"#
        let me = try JSONDecoder.fileAudit.decode(MeResponse.self, from: Data(json.utf8))
        #expect(me.roles.contains("FileAuditAdmins"))
    }

    @Test func problemDetails() throws {
        let json = #"{"type":"x","title":"Anmeldung fehlgeschlagen.","status":401,"traceId":"00-1"}"#
        let p = try JSONDecoder.fileAudit.decode(ProblemDetails.self, from: Data(json.utf8))
        #expect(p.title == "Anmeldung fehlgeschlagen.")
        #expect(p.status == 401)
    }
}
