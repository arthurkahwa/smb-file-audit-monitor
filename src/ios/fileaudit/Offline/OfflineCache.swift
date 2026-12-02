import Foundation

/// Caches Ereignisse lokal auf dem Dateisystem für Offline-Anzeige.
/// Speichert Events als JSON-Dateien im Sandbox-Caches-Verzeichnis.
@MainActor
final class OfflineCache {
    static let shared = OfflineCache()

    /// Maximal gespeicherte Ereignisse.
    private let maxEvents: Int = 500

    /// Cache-Verzeichnis-Pfad.
    private var cacheDirectory: URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first!
        return caches.appending(component: "fileaudit-offline")
    }

    private init() {
        try? FileManager.default.createDirectory(at: cacheDirectory, withIntermediateDirectories: true)
    }

    /// Speichert ein Ereignis im Offline-Cache.
    func store(_ event: EventDto) async {
        do {
            let fileUrl = cacheDirectory.appendingPathComponent("\(event.id).json")
            let data = try JSONEncoder().encode(event)
            try data.write(to: fileUrl)

            // Rufe alte Dateien auf, wenn das Limit erreicht ist.
            await trimOldEvents()
        } catch {
            debugPrint("Fehler beim Speichern: \(error.localizedDescription)")
        }
    }

    /// Speichert mehrere Ereignisse auf einmal.
    func store(_ events: [EventDto]) async {
        for event in events {
            try? await store(event)
        }
    }

    /// Gibt alle zwischengespeicherten Ereignisse zurück.
    func getStoredEvents() async -> [EventDto] {
        do {
            let fileUrls = try FileManager.default.contentsOfDirectory(
                at: cacheDirectory,
                includingPropertiesForKeys: [.contentModificationDateKey],
                options: .skipsHiddenFiles
            )
            let jsonFiles = fileUrls.filter { $0.pathExtension == "json" }
                .sorted {
                    (try? $0.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                        ?? Date.distantPast
                        <
                        (try? $1.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                        ?? Date.distantPast
                }

            return try jsonFiles.compactMap { fileUrl -> EventDto? in
                let data = try Data(contentsOf: fileUrl)
                return try JSONDecoder().decode(EventDto.self, from: data)
            }
        } catch {
            debugPrint("Fehler beim Laden aus Cache: \(error.localizedDescription)")
            return []
        }
    }

    /// Löscht alle zwischengespeicherten Ereignisse.
    func clear() async {
        try? FileManager.default.removeItem(at: cacheDirectory)
        try? FileManager.default.createDirectory(at: cacheDirectory, withIntermediateDirectories: true)
    }

    /// Löscht älteste Dateien, wenn das Limit überschritten wird.
    private func trimOldEvents() async {
        do {
            let fileUrls = try FileManager.default.contentsOfDirectory(
                at: cacheDirectory,
                includingPropertiesForKeys: [.contentModificationDateKey],
                options: .skipsHiddenFiles
            )

            let jsonFiles = fileUrls.filter { $0.pathExtension == "json" }

            if jsonFiles.count > maxEvents {
                let sorted = jsonFiles.sorted {
                    (try? $0.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                        ?? Date.distantPast
                        <
                        (try? $1.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                        ?? Date.distantPast
                }

                // Lösche die ältesten Dateien.
                let toDelete = sorted.prefix(sorted.count - maxEvents)
                for file in toDelete {
                    try? FileManager.default.removeItem(at: file)
                }
            }
        } catch {
            debugPrint("Fehler beim Aufräumen des Caches: \(error.localizedDescription)")
        }
    }

    /// Gibt die maximale Anzahl der gespeicherten Ereignisse zurück.
    func storedEventCount() async -> Int {
        do {
            let files = try FileManager.default.contentsOfDirectory(
                at: cacheDirectory,
                includingPropertiesForKeys: nil,
                options: .skipsHiddenFiles
            )
            return files.filter { $0.pathExtension == "json" }.count
        } catch {
            return 0
        }
    }
}
