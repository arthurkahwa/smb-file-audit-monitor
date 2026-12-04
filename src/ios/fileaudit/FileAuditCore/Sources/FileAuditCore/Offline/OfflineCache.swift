import Foundation

/// Besitzer des Offline-Stands: Web-App und angemeldeter Benutzer.
public struct CacheOwner: Codable, Sendable, Equatable {
    public let address: String
    public let userName: String

    public init(address: String, userName: String) {
        self.address = address
        self.userName = userName
    }
}

/// Zuletzt geladene Daten für die Offline-Anzeige (Ereignisse, Server, Freigaben, ML-Übersicht).
/// Ablage als JSON in „Application Support“ mit Dateischutz `complete` (nur bei entsperrtem Gerät lesbar)
/// und vom Backup ausgenommen. Ereignisse enthalten nur Pseudonyme (keine Klaridentität).
/// Der Stand gehört genau einem Benutzer an genau einer Web-App (`claim`); jedes Sitzungsende löscht ihn.
public struct OfflineCache: Sendable {
    private let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    /// Standardablage der App.
    public static var standard: OfflineCache {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return OfflineCache(directory: base.appending(path: "OfflineCache", directoryHint: .isDirectory))
    }

    /// Speichert nur, wenn ein Besitzer übernommen wurde (`claim`); nach `clear()` (Sitzungsende) wird verworfen.
    public func save<T: Encodable>(_ value: T, as name: String) {
        guard name == Self.ownerKey || FileManager.default.fileExists(atPath: file(Self.ownerKey).path) else { return }
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            var dir = directory
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? dir.setResourceValues(values)
            let data = try JSONEncoder.fileAudit.encode(value)
            #if os(iOS)
            try data.write(to: file(name), options: [.atomic, .completeFileProtection])
            #else
            try data.write(to: file(name), options: [.atomic])
            #endif
        } catch {
            // Cache ist optional: ein Schreibfehler darf die Anzeige nicht stören.
        }
    }

    public func load<T: Decodable>(_ name: String) -> T? {
        guard let data = try? Data(contentsOf: file(name)) else { return nil }
        return try? JSONDecoder.fileAudit.decode(T.self, from: data)
    }

    /// Zeitpunkt der letzten Speicherung (Anzeige „Stand: …“).
    public func savedOn(_ name: String) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: file(name).path))?[.modificationDate] as? Date
    }

    /// Übernimmt den Stand für `owner`; gehört er jemand anderem (oder niemandem), wird er vorher gelöscht.
    public func claim(for owner: CacheOwner) {
        let current: CacheOwner? = load(Self.ownerKey)
        if current != owner {
            clear()
            save(owner, as: Self.ownerKey)
        }
    }

    private static let ownerKey = "owner"

    public func clear() {
        try? FileManager.default.removeItem(at: directory)
    }

    private func file(_ name: String) -> URL {
        directory.appending(path: "\(name).json")
    }
}
