import SwiftUI

/// Hauptansicht des Live-Feeds: Ereignisliste mit Echtzeit-Updates über SignalR.
struct LiveFeedView: View {
    @State private var hubManager = HubConnectionManager()
    @State private var events: [EventDto] = []
    @State private var lookups: EventLookups?
    @State private var selectedServer: Int?
    @State private var selectedShare: Int?
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var latestLoadedId: Int64?
    @State private var showServerFilter = false
    @State private var showShareFilter = false

    var body: some View {
        NavigationStack {
            ZStack {
                if let error = errorMessage {
                    Text("Fehler: \(error)")
                        .foregroundStyle(.red)
                        .padding()
                } else if events.isEmpty && !isLoading {
                    Text("Keine Ereignisse verfügbar.\nStellen Sie sicher, dass ein Server abonniert ist.")
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding()
                } else {
                    eventList
                }
            }
            .navigationTitle("Live-Feed")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button(action: { showServerFilter = true }) {
                        Image(systemName: "server.rack")
                    }
                    .help("Server filtern")

                    Button(action: loadEvents) {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(isLoading)
                    .help("Erneut laden")
                }
            }
            .overlay {
                if isLoading { ProgressView() }
            }
            .onAppear {
                connectHub()
                loadEvents()
            }
            .sheet(isPresented: $showServerFilter) {
                serverFilterSheet
            }
        }
    }

    // MARK: UI Sections

    private var eventList: some View {
        List {
            ForEach(events) { event in
                EventRowView(event: event)
            }
        }
        .listStyle(.plain)
        .refreshable {
            await loadEvents()
        }
    }

    // MARK: Server Filter Sheet

    private var serverFilterSheet: some View {
        NavigationStack {
            List {
                Section("Server") {
                    Button("Alle anzeigen") {
                        selectedServer = nil
                        showServerFilter = false
                    }
                    .foregroundStyle(selectedServer == nil ? .accent : .primary)

                    ForEach(lookups?.servers ?? []) { server in
                        Button(server.name) {
                            selectedServer = server.id
                            showServerFilter = false
                        }
                        .foregroundStyle(selectedServer == server.id ? .accent : .primary)
                    }
                }
            }
            .navigationTitle("Server filtern")
        }
    }

    // MARK: Actions

    private func connectHub() {
        hubManager.onReceiveAuditEvent = { [weak self] event in
            Task { @MainActor in
                self?.events.append(event)
            }
        }

        Task {
            do {
                try await hubManager.connect()
            } catch {
                await MainActor.run {
                    errorMessage = error.localizedDescription
                }
            }
        }
    }

    private func loadEvents() async {
        await MainActor.run { isLoading = true }
        defer { Task { @MainActor { isLoading = false } } }

        do {
            let page = try await hubManager.fetchHistorical(beforeId: latestLoadedId)
            await MainActor.run {
                // Nur neue Ereignisse hinzufügen, bestehende nicht überschreiben.
                if latestLoadedId == nil {
                    events = page.items
                } else {
                    // Füge neue Ereignisse hinzu (die höheren IDs sind älter).
                    events.append(contentsOf: page.items.filter { $0.id > (latestLoadedId ?? 0) })
                }
                latestLoadedId = page.items.first?.id
                lookups = try await hubManager.fetchLookups()
            }
        } catch {
            await MainActor.run {
                errorMessage = error.localizedDescription
            }
        }
    }
}

#Preview {
    LiveFeedView()
}
