import FileAuditCore
import SwiftUI

/// Dateiserver mit Zustand (Online/Offline/Deaktiviert); Administratoren können per Wischen (de)aktivieren.
struct ServersView: View {
    @Environment(AppModel.self) private var model
    @State private var resource = Resource<[ServerDto]>(cacheKey: CacheKeys.servers)
    @State private var actionError: String?

    var body: some View {
        List {
            Section {
                ResourceStatus(resource: resource)
            }
            .listRowBackground(Color.clear)
            ResourceContent(resource: resource) { servers in
                if servers.isEmpty {
                    ContentUnavailableView("Keine Server", systemImage: "server.rack",
                                           description: Text("Es ist noch kein Watcher registriert."))
                } else {
                    ForEach(servers) { server in
                        NavigationLink(value: server) { ServerRow(server: server) }
                            .listRowBackground(Palette.surface.color)
                            .swipeActions(edge: .trailing) {
                                if model.isAdmin { toggleButton(server) }
                            }
                    }
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Palette.bg.color)
        .navigationTitle("Server")
        .navigationDestination(for: ServerDto.self) { server in
            SharesView(serverId: server.id, title: server.displayName)
        }
        .task { await reload() }
        .refreshable { await reload() }
        .alert("Aktion fehlgeschlagen", isPresented: .constant(actionError != nil)) {
            Button("OK") { actionError = nil }
        } message: {
            Text(actionError ?? "")
        }
    }

    private func reload() async {
        await resource.load(model) { try await $0.get("/api/servers") }
        if let servers = resource.value, resource.cachedOn == nil { model.updateServers(servers) }
    }

    private func toggleButton(_ server: ServerDto) -> some View {
        let enable = server.status == .disabled
        return Button(enable ? "Aktivieren" : "Deaktivieren") {
            Task {
                do {
                    try await model.auth.client()?.send("PUT", "/api/servers/\(server.id)", body: UpdateServerDto(isEnabled: enable))
                    await reload()
                } catch {
                    actionError = error.localizedDescription
                }
            }
        }
        .tint(enable ? Palette.accent.color : Palette.debug.color)
    }
}

struct ServerRow: View {
    let server: ServerDto

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            ServerStatusBadge(status: server.status)
                .frame(width: 110, alignment: .leading)
            VStack(alignment: .leading, spacing: 4) {
                Text(server.displayName).font(.headline).foregroundStyle(Palette.text.color)
                Text(server.machineName).font(.dataSmall).foregroundStyle(Palette.muted.color)
                HStack(spacing: 14) {
                    detail("Herzschlag", server.lastHeartbeatOn.map { $0.formatted(.relative(presentation: .named)) } ?? "nie")
                    detail("Version", server.watcherVersion ?? "–")
                    detail("Freigaben", "\(server.shareCount)")
                    detail("Abgleich", server.lastScrubOn.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "nie")
                }
            }
            Spacer()
            if server.auditProblemCount > 0 {
                BadgeView(text: "\(server.auditProblemCount) Audit-Warnung(en)",
                          style: BadgeStyle(foreground: Palette.warn, background: Palette.warnBg))
            }
        }
        .padding(.vertical, 4)
    }

    private func detail(_ key: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            MicroLabel(key)
            Text(value).font(.dataSmall).monospacedDigit().foregroundStyle(Palette.text.color)
        }
    }
}

/// Online = Akzent (grün/teal), Offline = Rot, Deaktiviert = Slate.
struct ServerStatusBadge: View {
    let status: ServerStatus

    var body: some View {
        switch status {
        case .online: BadgeView(text: "Online", style: BadgeStyle(foreground: Palette.accent, background: Palette.accentSoft))
        case .offline: BadgeView(text: "Offline", style: BadgeStyle(foreground: Palette.err, background: Palette.errBg), pulses: true)
        case .disabled: BadgeView(text: "Deaktiviert", style: BadgeStyle(foreground: Palette.debug, background: Palette.debugBg))
        case let .unknown(raw): BadgeView(text: raw, style: BadgeStyle(foreground: Palette.muted, background: Palette.surface2))
        }
    }
}
