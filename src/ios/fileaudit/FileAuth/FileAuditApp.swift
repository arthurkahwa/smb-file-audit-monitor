import SwiftUI

@main
struct FileAuditApp: App {
    @State private var authProvider = JwtAuthProvider()
    @State private var hubManager = HubConnectionManager()
    @State private var networkMonitor = NetworkMonitor()

    var body: some Scene {
        WindowGroup {
            Group {
                if authProvider.isAuthenticated || authProvider.hasValidToken {
                    mainContent
                        .onAppear {
                            connectHub()
                            setupNetworkMonitoring()
                        }
                } else {
                    LoginView(onSubmit: { username, password, realm, kdcHost in
                        try await authProvider.login(username: username, password: password, realm: realm, kdcHost: kdcHost)
                    })
                    .onAppear {
                        // Prüfe, ob ein zwischengespeichertes Kerberos-Ticket existiert.
                    }
                }
            }
        }
    }

    // MARK: - Main Content (TabView mit 5 Tabs)

    private var mainContent: some View {
        TabView {
            // Tab 1: Live-Feed
            LiveFeedView()
                .tabItem {
                    Label("Live-Feed", systemImage: "waveform")
                }

            // Tab 2: Server
            ServersView(onServerSelected: { _ in })
                .tabItem {
                    Label("Server", systemImage: "server.rack")
                }

            // Tab 3: ML-Insights
            MLInsightsView()
                .tabItem {
                    Label("ML-Insights", systemImage: "chart.xyaxis.line")
                }

            // Tab 4: Ereignisprotokoll
            EventLogView()
                .tabItem {
                    Label("Ereignisprotokoll", systemImage: "list.bullet")
                }

            // Tab 5: Sicherheit
            SecurityView()
                .tabItem {
                    Label("Sicherheit", systemImage: "shield")
                }
        }
        .tint(Color(red: 0.18, green: 0.83, blue: 0.75)) // --accent (teal)
    }

    // MARK: - Hub Connection

    private func connectHub() {
        hubManager.onReceiveAuditEvent = { [weak self] event in
            Task { @MainActor in
                // Ereignis auch im Offline-Cache speichern.
                await OfflineCache.shared.store(event)
            }
        }

        Task {
            do {
                try await hubManager.connect()
            } catch {
                await MainActor.run {
                    debugPrint("SignalR-Verbindung fehlgeschlagen: \(error.localizedDescription)")
                }
            }
        }
    }

    // MARK: - Network Monitoring

    private func setupNetworkMonitoring() {
        networkMonitor.onReachabilityChanged = { reachable in
            Task { @MainActor in
                debugPrint("Netzwerk verfügbar: \(reachable)")
            }
        }
    }
}
