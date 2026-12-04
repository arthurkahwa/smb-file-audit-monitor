import Foundation
import Testing
@testable import FileAuditCore

/// Server-URL: einzige Angabe, die zwischen Lab und Produktion wechselt.
struct ServerAddressTests {
    @Test(arguments: [
        ("https://fileaudit.example.local", "https://fileaudit.example.local"),
        ("https://fileaudit.example.local/", "https://fileaudit.example.local"),
        ("  https://fileaudit.example.local:8443/  ", "https://fileaudit.example.local:8443"),
        ("fileaudit.example.local", "https://fileaudit.example.local"),
        ("https://host.example.local/fileaudit/", "https://host.example.local/fileaudit"),
        ("HTTPS://Host.Example.Local", "https://host.example.local"),
    ])
    func normalisiert(input: String, expected: String) throws {
        #expect(try ServerAddress(input).url.absoluteString == expected)
    }

    @Test(arguments: ["", "   ", "http://fileaudit.example.local", "ftp://x", "https://", "https://a b", "https://host?x=1"])
    func lehntAb(input: String) {
        #expect(throws: ServerAddress.Error.self) { try ServerAddress(input) }
    }

    @Test func endpunkteHaengenAnBasispfad() throws {
        let a = try ServerAddress("https://host.example.local/fileaudit")
        #expect(a.endpoint("/api/auth/login").absoluteString == "https://host.example.local/fileaudit/api/auth/login")
        #expect(a.endpoint("api/events").absoluteString == "https://host.example.local/fileaudit/api/events")
    }
}
