import SwiftUI

/// Paginierte Ereignisprotokoll-Ansicht mit Filtern (Server, Freigabe, Aktion, Zeitraum).
struct EventLogView: View {
    @State private var viewModel = EventLogViewModel()
    @State private var showFilterSheet = false
    @State private var selectedEvent: EventDto?

    var body: some View {
        NavigationStack {
            ZStack {
                if let error = viewModel.errorMessage {
                    Text("Fehler: \(error)")
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                        .padding()
                } else if viewModel.events.isEmpty && !viewModel.isLoading {
                    Text("Keine Ereignisse gefunden.")
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding()
                } else {
                    eventList
                }
            }
            .navigationTitle("Ereignisprotokoll")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button(action: { showFilterSheet = true }) {
                        Image(systemName: "line.3.horizontal.decrease.circle")
                    }
                    .help("Filter")

                    Button(action: { viewModel.loadEvents() }) {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(viewModel.isLoading)
                }
            }
            .overlay {
                if viewModel.isLoading { ProgressView() }
            }
            .sheet(isPresented: $showFilterSheet) {
                filterSheet
            }
            .navigationDestination(item: $selectedEvent) { event in
                EventDetailRowView(event: event)
            }
            .onAppear {
                viewModel.loadEvents()
                // Infinite-Scroll-Erkennung: onAppear des letzten List-Elements würde mehr laden.
            }
        }
    }

    // MARK: - Event List

    private var eventList: some View {
        List(viewModel.events) { event in
            EventRowView(event: event)
                .onTapGesture {
                    selectedEvent = event
                }
        }
        .listStyle(.plain)
        .refreshable {
            await viewModel.loadEvents()
        }
    }

    // MARK: - Filter Sheet

    private var filterSheet: some View {
        NavigationStack {
            Form {
                Section("Server") {
                    Button("Alle anzeigen") {
                        viewModel.filter.serverId = nil
                    }

                    ForEach(availableServers) { server in
                        Button(server.name) {
                            viewModel.filter.serverId = viewModel.filter.serverId == server.id ? nil : server.id
                        }
                        .foregroundStyle(viewModel.filter.serverId == server.id ? .accent : .primary)
                    }
                }

                Section("Aktion") {
                    Button("Alle Aktionen") {
                        viewModel.filter.action = nil
                    }

                    ForEach(actionOptions, id: \.self) { action in
                        Button(action) {
                            viewModel.filter.action = viewModel.filter.action == action ? nil : action
                        }
                        .foregroundStyle(viewModel.filter.action == action ? .accent : .primary)
                    }
                }

                Section("Zeitraum") {
                    DatePicker("Von", selection: Binding(get: { viewModel.filter.from ?? Date.now.addingTimeInterval(-30*24*3600) }), displayedComponents: .date)
                        .onChange(of: viewModel.filter.from) { _ in }

                    DatePicker("Bis", selection: Binding(get: { viewModel.filter.to ?? Date.now }), displayedComponents: .date)
                        .onChange(of: viewModel.filter.to) { _ in }
                }

                Section {
                    Button("Filter zurücksetzen") {
                        viewModel.filter = EventFilter()
                    }
                    .foregroundStyle(.red)
                }
            }
            .navigationTitle("Filter")
            .navigationBarItems(trailing: Button("Fertig") {
                showFilterSheet = false
                viewModel.loadEvents()
            })
        }
    }

    // MARK: - Filter Options

    private var availableServers: [LookupItem] {
        [] // Kann über einen lookups-Shared-State erweitert werden.
    }

    private var actionOptions: [String] {
        ["Create", "Update", "Delete", "Rename"]
    }

    // MARK: - Infinite Scroll (Placeholder)

    private func setupInfiniteScroll() {
        // Infinite-Scroll-Erkennung über ScrollViewReader oder onAppear des letzten Elements.
    }
}

#Preview {
    NavigationStack {
        EventLogView()
    }
}
