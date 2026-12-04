import Foundation
import Security
import Testing
@testable import FileAuditCore

/// Ende-zu-Ende gegen eine laufende Web-App (Lab). Nur aktiv, wenn die Umgebungsvariablen gesetzt sind:
/// `FILEAUDIT_LAB_URL`, `FILEAUDIT_LAB_USER`, `FILEAUDIT_LAB_PASSWORD`, optional `FILEAUDIT_LAB_CA` (PEM/DER der
/// Lab-Stammzertifizierungsstelle; wird nur in diesem Test zusätzlich vertraut, die App nutzt den System-Trust).
enum LabConfig {
    static let env = ProcessInfo.processInfo.environment
    static var url: String? { env["FILEAUDIT_LAB_URL"] }
    static var user: String? { env["FILEAUDIT_LAB_USER"] }
    static var password: String? { env["FILEAUDIT_LAB_PASSWORD"] }
    static var isSet: Bool { url != nil && user != nil && password != nil }

    /// Optional `FILEAUDIT_LAB_PROXY` (`host:port`, HTTPS-CONNECT-Proxy) für Rechner ohne Lab-DNS.
    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        if let proxy = env["FILEAUDIT_LAB_PROXY"], let colon = proxy.lastIndex(of: ":"), let port = Int(proxy[proxy.index(after: colon)...]) {
            let host = String(proxy[..<colon])
            configuration.connectionProxyDictionary = [
                "HTTPSEnable": 1, "HTTPSProxy": host, "HTTPSPort": port,
                "HTTPEnable": 1, "HTTPProxy": host, "HTTPPort": port,
            ]
        }
        guard let path = env["FILEAUDIT_LAB_CA"], let anchor = loadCertificate(path) else { return URLSession(configuration: configuration) }
        return URLSession(configuration: configuration, delegate: AnchorDelegate(anchor: anchor), delegateQueue: nil)
    }

    private static func loadCertificate(_ path: String) -> SecCertificate? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        if let text = String(data: data, encoding: .utf8), text.contains("BEGIN CERTIFICATE") {
            let base64 = text.components(separatedBy: "\n").filter { !$0.hasPrefix("-----") }.joined()
            return Data(base64Encoded: base64).flatMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        }
        return SecCertificateCreateWithData(nil, data as CFData)
    }
}

/// Vertraut zusätzlich der angegebenen Lab-CA (nur Test).
final class AnchorDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    let anchor: SecCertificate
    init(anchor: SecCertificate) { self.anchor = anchor }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else { return (.performDefaultHandling, nil) }
        SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, false)
        return SecTrustEvaluateWithError(trust, nil) ? (.useCredential, URLCredential(trust: trust)) : (.cancelAuthenticationChallenge, nil)
    }
}

@MainActor
@Suite(.enabled(if: LabConfig.isSet), .serialized)
struct LabIntegrationTests {
    @Test func anmeldungUndLiveHub() async throws {
        let http = LabConfig.session()
        let auth = AuthService(store: MemorySessionStore(), http: http)
        try await auth.login(server: LabConfig.url!, username: LabConfig.user!, password: LabConfig.password!)
        let session = try #require(auth.session)
        #expect(!session.roles.isEmpty)

        let client = try #require(auth.client())
        let page: EventPage = try await client.get("/api/events", query: [URLQueryItem(name: "pageSize", value: "20")])
        let lookups: EventLookups = try await client.get("/api/events/lookups")
        print("Lab: \(page.items.count) Ereignisse, \(lookups.servers.count) Server, Rollen \(session.roles)")

        let feed = HubAuditFeed(address: session.address, http: http, sockets: URLSessionWebSocketFactory(session: http),
                                token: { await auth.currentToken })
        _ = try await feed.connect()
        try await feed.subscribeToAll()
        let replay = try await feed.resume(after: page.items.first?.id ?? 0)
        print("Lab: Resume → \(replay.status.rawValue), latestId \(replay.latestId), \(replay.events.count) nachgeliefert")
        await feed.disconnect()

        await auth.signOut()
        #expect(auth.session == nil)
    }
}
