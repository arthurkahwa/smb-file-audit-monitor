import FileAuditCore
import SwiftUI

/// Hinweisleiste oben: offline (Gerät ohne Netz), Live-Verbindung getrennt, Server offline.
struct StatusBanners: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(spacing: 0) {
            if !model.network.isReachable {
                banner("Offline – keine Netzwerkverbindung. Angezeigt wird der zuletzt geladene Stand.",
                       icon: "wifi.slash", style: BadgeStyle(foreground: Palette.warn, background: Palette.warnBg))
                    .accessibilityIdentifier("banner.offline")
            } else if model.feed?.state == .reconnecting {
                banner("Live-Verbindung unterbrochen – neuer Versuch läuft. \(model.feed?.lastError ?? "")",
                       icon: "bolt.horizontal.circle", style: BadgeStyle(foreground: Palette.warn, background: Palette.warnBg))
                    .accessibilityIdentifier("banner.reconnecting")
            }
            if ServerDto.anyOffline(model.servers) {
                let names = model.servers.filter { $0.status == .offline }.map(\.displayName).joined(separator: ", ")
                banner("Dateiserver offline: \(names)", icon: "server.rack",
                       style: BadgeStyle(foreground: Palette.err, background: Palette.errBg))
                    .accessibilityIdentifier("banner.serverOffline")
            }
        }
    }

    private func banner(_ text: String, icon: String, style: BadgeStyle) -> some View {
        Label(text, systemImage: icon)
            .font(.callout.weight(.medium))
            .foregroundStyle(style.foreground.color)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(style.background.color)
    }
}

/// Zustand einer geladenen Ansicht: Laden, Fehler, Offline-Stand.
struct ResourceStatus<Value: Codable & Sendable>: View {
    let resource: Resource<Value>

    var body: some View {
        if let cachedOn = resource.cachedOn {
            Label("Offline-Stand vom \(cachedOn.formatted(date: .abbreviated, time: .shortened))", systemImage: "clock.arrow.circlepath")
                .font(.caption)
                .foregroundStyle(Palette.warn.color)
        } else if let errorText = resource.errorText {
            Label(errorText, systemImage: "exclamationmark.triangle")
                .font(.caption)
                .foregroundStyle(Palette.err.color)
        }
    }
}

/// Inhalt einer Ansicht abhängig vom Ladezustand.
struct ResourceContent<Value: Codable & Sendable, Content: View>: View {
    let resource: Resource<Value>
    @ViewBuilder let content: (Value) -> Content

    var body: some View {
        if let value = resource.value {
            content(value)
        } else if resource.isLoading {
            ProgressView("Wird geladen …").frame(maxWidth: .infinity, minHeight: 200)
        } else {
            ContentUnavailableView("Keine Daten", systemImage: "icloud.slash",
                                   description: Text(resource.errorText ?? "Noch nichts geladen."))
        }
    }
}
