import Foundation

/// Basis-URL der Web-App – die einzige Angabe, die zwischen Lab und Produktion wechselt.
/// Nur HTTPS (Token und Kennwort gehen über diese Verbindung); ohne Schema wird `https://` ergänzt.
public struct ServerAddress: Codable, Sendable, Hashable {
    public enum Error: Swift.Error, Equatable {
        case empty
        case notHTTPS
        case invalid
    }

    public let url: URL

    public init(_ text: String) throws(Error) {
        var raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { throw .empty }
        if !raw.contains("://") { raw = "https://" + raw }
        guard var components = URLComponents(string: raw), let scheme = components.scheme?.lowercased() else { throw .invalid }
        guard scheme == "https" else { throw .notHTTPS }
        guard let host = components.host, !host.isEmpty, components.query == nil, components.fragment == nil,
              components.user == nil, components.password == nil else { throw .invalid }
        components.scheme = "https"
        components.host = host.lowercased()
        while components.path.hasSuffix("/") { components.path.removeLast() }
        guard let url = components.url else { throw .invalid }
        self.url = url
    }

    /// Absolute URL eines Endpunkts relativ zur Basis (Basispfad bleibt erhalten).
    public func endpoint(_ path: String) -> URL {
        let relative = path.hasPrefix("/") ? String(path.dropFirst()) : path
        return url.appending(path: relative)
    }

    public var displayString: String { url.absoluteString }
}
