import FileAuditCore
import Foundation
import Observation

/// Geladene Daten einer Ansicht mit Offline-Rückfall: bei fehlender Verbindung wird der letzte Stand
/// aus dem `OfflineCache` gezeigt (mit Zeitstempel), Fehler werden verständlich angezeigt.
@MainActor
@Observable
final class Resource<Value: Codable & Sendable> {
    private(set) var value: Value?
    private(set) var isLoading = false
    private(set) var errorText: String?
    /// Gesetzt, wenn `value` aus dem Offline-Speicher stammt.
    private(set) var cachedOn: Date?

    @ObservationIgnored private let cacheKey: String?

    init(cacheKey: String? = nil) {
        self.cacheKey = cacheKey
    }

    func load(_ model: AppModel, fetch: @escaping @Sendable (APIClient) async throws -> Value) async {
        guard model.session != nil else { return }
        isLoading = true
        defer { isLoading = false }
        do {
            // Endet die Sitzung während des Abrufs, wird das Ergebnis verworfen (weder Anzeige noch Offline-Speicher).
            guard let fresh = try await model.auth.fetchForCurrentSession(fetch) else { return }
            value = fresh
            errorText = nil
            cachedOn = nil
            if let cacheKey { model.cache.save(fresh, as: cacheKey) }
        } catch is CancellationError {
            return
        } catch {
            guard model.session != nil else { return }
            errorText = error.localizedDescription
            if value == nil, let cacheKey, let cached: Value = model.cache.load(cacheKey) {
                value = cached
                cachedOn = model.cache.savedOn(cacheKey)
            }
        }
    }
}
