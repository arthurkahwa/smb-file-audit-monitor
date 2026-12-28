import Foundation
import Testing
@testable import FileAuditCore

/// Klarnamen statt Pseudonym (Nutzerentscheidung 2026-12-04, Issue #85): Der Server liefert `subjectName`
/// für berechtigte Rollen; ohne Namen fällt die Anzeige auf das Pseudonym zurück.
struct SubjectNameTests {
    private let eventJson = """
    {"id":42,"timestamp":"2026-12-02T10:11:12+00:00","action":"Create","filePath":"x","pathTruncated":false,
     "oldFilePath":null,"serverId":1,"serverName":"FS01","shareId":3,"shareName":"P","attributionState":"Matched",
     "correlationConfidence":1,"subjectId":7,"riskLevel":null,"anomalyScore":null,"isSuspicious":null,
     "subjectName":"Erika Muster"}
    """

    @Test func ereignisMitKlarname() throws {
        let e = try JSONDecoder.fileAudit.decode(EventDto.self, from: Data(eventJson.utf8))
        #expect(e.subjectName == "Erika Muster")
        #expect(e.subjectLabel == "Erika Muster")
    }

    @Test func ereignisOhneNamenZeigtPseudonym() throws {
        let json = eventJson.replacingOccurrences(of: #""subjectName":"Erika Muster""#, with: #""subjectName":null"#)
        let e = try JSONDecoder.fileAudit.decode(EventDto.self, from: Data(json.utf8))
        #expect(e.subjectName == nil)
        #expect(e.subjectLabel == "Subjekt 7")
    }

    @Test func platzhalterDesServersWirdUnveraendertAngezeigt() throws {
        let json = eventJson.replacingOccurrences(of: "Erika Muster", with: "gelöschte Identität")
        let e = try JSONDecoder.fileAudit.decode(EventDto.self, from: Data(json.utf8))
        #expect(e.subjectLabel == "gelöschte Identität")
    }

    @Test func klarnameUeberlebtDenOfflineSpeicher() throws {
        let e = try JSONDecoder.fileAudit.decode(EventDto.self, from: Data(eventJson.utf8))
        let data = try JSONEncoder.fileAudit.encode([e])
        let back = try JSONDecoder.fileAudit.decode([EventDto].self, from: data)
        #expect(back.first?.subjectName == "Erika Muster")
    }

    @Test func mlInsightsMitKlarnamen() throws {
        let risky = try JSONDecoder.fileAudit.decode([RiskyFile].self, from: Data(
            #"[{"filePath":"x","subjectId":7,"score":0.93,"riskLevel":"Critical","subjectName":"Erika Muster"}]"#.utf8))
        #expect(risky[0].subjectLabel == "Erika Muster")
        let users = try JSONDecoder.fileAudit.decode([TopUser].self, from: Data(
            #"[{"subjectId":7,"count":12,"avgScore":0.81,"subjectName":"LAB\\bob"},{"subjectId":8,"count":1,"avgScore":0.5}]"#.utf8))
        #expect(users[0].subjectLabel == #"LAB\bob"#)
        #expect(users[1].subjectLabel == "Subjekt 8")
    }

    @Test func filterAuswahlMitNamen() throws {
        let items = try JSONDecoder.fileAudit.decode([SubjectLookupItem].self, from: Data(
            #"[{"id":42,"name":"Erika Muster"},{"id":43,"name":"LAB\\bob"}]"#.utf8))
        #expect(items.map(\.id) == [42, 43])
        #expect(items[1].name == #"LAB\bob"#)
    }
}
