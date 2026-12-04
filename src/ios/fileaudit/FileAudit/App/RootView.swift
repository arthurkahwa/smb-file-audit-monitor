import FileAuditCore
import SwiftUI

/// Bereiche der Seitenleiste (Spec Component 5, iPad-Layout).
enum SidebarItem: String, CaseIterable, Identifiable, Hashable {
    case liveFeed, servers, shares, insights, eventLog, security, settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .liveFeed: "Live-Feed"
        case .servers: "Server"
        case .shares: "Freigaben"
        case .insights: "ML-Insights"
        case .eventLog: "Ereignisprotokoll"
        case .security: "Sicherheit"
        case .settings: "Einstellungen"
        }
    }

    var icon: String {
        switch self {
        case .liveFeed: "waveform"
        case .servers: "server.rack"
        case .shares: "folder"
        case .insights: "chart.xyaxis.line"
        case .eventLog: "list.bullet.rectangle"
        case .security: "checkmark.shield"
        case .settings: "gearshape"
        }
    }
}

/// Hauptansicht nach der Anmeldung: Seitenleiste + Detail, Hinweisleisten und Manipulationsalarm.
struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var selection: SidebarItem? = .liveFeed

    var body: some View {
        NavigationSplitView {
            List(SidebarItem.allCases, selection: $selection) { item in
                Label(item.title, systemImage: item.icon)
                    .tag(item)
                    .accessibilityIdentifier("sidebar.\(item.rawValue)")
            }
            .navigationTitle("FileAudit")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) { LedgerShield(tampered: model.feed?.tamperAlert != nil) }
                ToolbarItem(placement: .topBarTrailing) { LiveIndicator(state: model.feed?.state ?? .stopped) }
            }
        } detail: {
            VStack(spacing: 0) {
                StatusBanners()
                NavigationStack {
                    detail(for: selection ?? .liveFeed)
                }
            }
        }
        .fullScreenCover(item: Binding(get: { model.feed?.tamperAlert }, set: { if $0 == nil { model.feed?.acknowledgeTamperAlert() } })) { alert in
            TamperAlertView(alert: alert) { model.feed?.acknowledgeTamperAlert() }
        }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .background: model.persistFeed()
            case .active:
                Task { await model.auth.refreshIfNeeded() }
                if model.feed?.state == .reconnecting { model.feed?.reconnectNow() }
            default: break
            }
        }
    }

    @ViewBuilder
    private func detail(for item: SidebarItem) -> some View {
        switch item {
        case .liveFeed: LiveFeedView()
        case .servers: ServersView()
        case .shares: SharesView()
        case .insights: MLInsightsView()
        case .eventLog: EventLogView()
        case .security: SecurityView()
        case .settings: SettingsView()
        }
    }
}

extension LedgerVerificationDto: @retroactive Identifiable {
    public var id: Date { verifiedOn }
}

/// Ledger-Schild wie in der Web-Konsole: Akzent = in Ordnung, Rot = Manipulationsalarm.
struct LedgerShield: View {
    let tampered: Bool

    var body: some View {
        Image(systemName: tampered ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
            .foregroundStyle(tampered ? Palette.err.color : Palette.accent.color)
            .accessibilityLabel(tampered ? "Ledger: Manipulation erkannt" : "Ledger in Ordnung")
    }
}

/// LIVE-Anzeige: Akzent bei Verbindung, Amber beim Wiederverbinden, gedämpft ohne Verbindung.
struct LiveIndicator: View {
    let state: FeedState
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var color: Color {
        switch state {
        case .live: Palette.accent.color
        case .connecting, .reconnecting: Palette.warn.color
        case .stopped: Palette.faint.color
        }
    }

    private var label: String {
        switch state {
        case .live: "LIVE"
        case .connecting: "VERBINDE"
        case .reconnecting: "GETRENNT"
        case .stopped: "AUS"
        }
    }

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 9, height: 9)
                .symbolEffectPulse(active: state == .live && !reduceMotion)
            Text(label)
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .tracking(1.2)
                .foregroundStyle(color)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Live-Verbindung: \(label)")
        .accessibilityIdentifier("live.indicator")
    }
}
