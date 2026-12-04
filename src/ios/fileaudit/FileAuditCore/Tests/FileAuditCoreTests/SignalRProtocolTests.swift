import Foundation
import Testing
@testable import FileAuditCore

/// SignalR-JSON-Hub-Protokoll (Nachrichten durch 0x1E getrennt).
struct SignalRProtocolTests {
    @Test func handshake() {
        #expect(SignalRProtocol.handshakeRequest == "{\"protocol\":\"json\",\"version\":1}\u{1e}")
    }

    @Test func zerlegtMehrereNachrichten() {
        let text = "{\"type\":6}\u{1e}{\"type\":6}\u{1e}"
        #expect(SignalRProtocol.frames(text) == ["{\"type\":6}", "{\"type\":6}"])
    }

    @Test func handshakeAntwort() throws {
        #expect(try SignalRProtocol.parseHandshake("{}") == nil)
        #expect(try SignalRProtocol.parseHandshake(#"{"error":"Requested protocol 'json' is not available."}"#)
            == "Requested protocol 'json' is not available.")
    }

    @Test func aufrufVomServer() throws {
        let frame = #"{"type":1,"target":"ReceiveAuditEvent","arguments":[{"id":5,"x":[1,2]}]}"#
        guard case let .invocation(target, arguments) = try SignalRProtocol.parse(frame) else {
            Issue.record("keine Invocation"); return
        }
        #expect(target == "ReceiveAuditEvent")
        #expect(arguments.count == 1)
        let object = try JSONSerialization.jsonObject(with: arguments[0]) as? [String: Any]
        #expect(object?["id"] as? Int == 5)
    }

    @Test func abschlussMitErgebnis() throws {
        let frame = #"{"type":3,"invocationId":"7","result":{"status":"replayed","events":[],"latestId":3}}"#
        guard case let .completion(id, result, error) = try SignalRProtocol.parse(frame) else {
            Issue.record("kein Completion"); return
        }
        #expect(id == "7")
        #expect(error == nil)
        let replay = try JSONDecoder.fileAudit.decode(ReplayResult.self, from: try #require(result))
        #expect(replay.latestId == 3)
    }

    @Test func abschlussOhneErgebnis() throws {
        #expect(try SignalRProtocol.parse(#"{"type":3,"invocationId":"1"}"#) == .completion(invocationId: "1", result: nil, error: nil))
        #expect(try SignalRProtocol.parse(#"{"type":3,"invocationId":"2","error":"Ungültige Position."}"#)
            == .completion(invocationId: "2", result: nil, error: "Ungültige Position."))
    }

    @Test func pingUndSchliessen() throws {
        #expect(try SignalRProtocol.parse(#"{"type":6}"#) == .ping)
        #expect(try SignalRProtocol.parse(#"{"type":7,"error":"Connection closed with an error.","allowReconnect":true}"#)
            == .close(error: "Connection closed with an error.", allowReconnect: true))
        #expect(try SignalRProtocol.parse(#"{"type":7}"#) == .close(error: nil, allowReconnect: false))
    }

    @Test func unbekannterTypWirdIgnoriert() throws {
        #expect(try SignalRProtocol.parse(#"{"type":2,"invocationId":"1","item":1}"#) == .other)
    }

    @Test func kaputtesJsonWirft() {
        #expect(throws: (any Error).self) { try SignalRProtocol.parse("{nope") }
    }

    @Test func aufrufKodieren() throws {
        let text = try SignalRProtocol.invocation(id: "4", target: "Resume", arguments: [Int64(42)])
        #expect(text.hasSuffix("\u{1e}"))
        let object = try JSONSerialization.jsonObject(with: Data(text.dropLast().utf8)) as? [String: Any]
        #expect(object?["type"] as? Int == 1)
        #expect(object?["invocationId"] as? String == "4")
        #expect(object?["target"] as? String == "Resume")
        #expect(object?["arguments"] as? [Int] == [42])
    }

    @Test func aufrufOhneArgumente() throws {
        let text = try SignalRProtocol.invocation(id: "1", target: "SubscribeToAll", arguments: [])
        let object = try JSONSerialization.jsonObject(with: Data(text.dropLast().utf8)) as? [String: Any]
        #expect((object?["arguments"] as? [Any])?.isEmpty == true)
    }

    @Test func negotiateAntwort() throws {
        let json = #"{"negotiateVersion":1,"connectionId":"c","connectionToken":"tok","availableTransports":[{"transport":"WebSockets","transferFormats":["Text","Binary"]}]}"#
        let n = try JSONDecoder().decode(NegotiateResponse.self, from: Data(json.utf8))
        #expect(n.connectionToken == "tok")
        #expect(n.supportsWebSockets)
        let ohne = #"{"connectionId":"c","availableTransports":[{"transport":"LongPolling","transferFormats":["Text"]}]}"#
        #expect(try JSONDecoder().decode(NegotiateResponse.self, from: Data(ohne.utf8)).supportsWebSockets == false)
    }

    @Test func webSocketUrl() throws {
        let a = try ServerAddress("https://fa.example.local/app")
        #expect(SignalRProtocol.negotiateURL(a, hubPath: "/hubs/audit").absoluteString
            == "https://fa.example.local/app/hubs/audit/negotiate?negotiateVersion=1")
        #expect(SignalRProtocol.webSocketURL(a, hubPath: "/hubs/audit", connectionToken: "a+b/c").absoluteString
            == "wss://fa.example.local/app/hubs/audit?id=a%2Bb/c")
    }
}
