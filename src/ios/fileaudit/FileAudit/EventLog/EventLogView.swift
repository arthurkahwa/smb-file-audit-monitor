import FileAuditCore
import SwiftUI

/// Ereignisprotokoll: gefilterte, seitenweise Abfrage des Ledgers (`GET /api/events`, Keyset-Cursor).
struct EventLogView: View {
    @Environment(AppModel.self) private var model
    @State private var query = EventLogQuery()
    @State private var useFrom = false
    @State private var useTo = false
    @State private var from = Calendar.current.startOfDay(for: .now)
    @State private var to = Date.now
    @State private var items: [EventDto] = []
    @State private var nextCursor: Int64?
    @State private var isLoading = false
    @State private var errorText: String?
    @State private var threshold: Double?
    @State private var selected: EventDto?

    private static let actions = ["Create", "Update", "Delete", "Rename", "Move", "PermissionChange"]
    private static let attributions = ["Matched", "Inferred", "NoSubject", "NoFsEvent", "Ambiguous", "Reconciled"]

    var body: some View {
        List {
            Section { filterForm }
                .listRowBackground(Palette.surface.color)
            Section {
                if let errorText {
                    Label(errorText, systemImage: "exclamationmark.triangle").foregroundStyle(Palette.err.color)
                        .listRowBackground(Palette.errBg.color)
                }
                if items.isEmpty && !isLoading && errorText == nil {
                    ContentUnavailableView("Keine Treffer", systemImage: "magnifyingglass", description: Text("Filter anpassen."))
                        .listRowBackground(Color.clear)
                }
                ForEach(items) { event in
                    Button { selected = event } label: {
                        HStack(spacing: 0) {
                            EventRowView(event: event)
                            if let score = event.anomalyScore {
                                Text(score.formatted(.number.precision(.fractionLength(2))))
                                    .font(.dataSmall).monospacedDigit()
                                    .foregroundStyle(scoreColor(event))
                                    .padding(.trailing, 12)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Palette.surface.color)
                }
                if nextCursor != nil {
                    Button("Weitere laden") { Task { await load(reset: false) } }
                        .disabled(isLoading)
                        .frame(maxWidth: .infinity)
                }
                if isLoading { ProgressView().frame(maxWidth: .infinity) }
            } header: {
                HStack {
                    MicroLabel("\(items.count) Ereignisse")
                    Spacer()
                    if let threshold { MicroLabel("Anomalie-Schwelle \(threshold.formatted(.number.precision(.fractionLength(2))))") }
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Palette.bg.color)
        .navigationTitle("Ereignisprotokoll")
        .task {
            await load(reset: true)
            if let client = model.auth.client(), let display: EventDisplayDto = try? await client.get("/api/events/display") {
                threshold = display.anomalyScoreThreshold
            }
        }
        .refreshable { await load(reset: true) }
        .sheet(item: $selected) { event in NavigationStack { EventDetailView(event: event) } }
    }

    /// Score-Farbe passend zum Risiko (Spec 4b): Rot bei High/Critical, Amber bei Medium, sonst gedämpft.
    private func scoreColor(_ event: EventDto) -> Color {
        switch event.riskLevel {
        case "High", "Critical": Palette.err.color
        case "Medium": Palette.warn.color
        default: Palette.muted.color
        }
    }

    private var filterForm: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Picker("Server", selection: $query.serverId) {
                    Text("Alle Server").tag(Int?.none)
                    ForEach(model.lookups.servers) { Text($0.name).tag(Int?.some($0.id)) }
                }
                Picker("Freigabe", selection: $query.shareId) {
                    Text("Alle Freigaben").tag(Int?.none)
                    ForEach(model.lookups.shares.filter { query.serverId == nil || $0.serverId == query.serverId }) {
                        Text($0.name).tag(Int?.some($0.id))
                    }
                }
                Picker("Aktion", selection: $query.action) {
                    Text("Alle Aktionen").tag(String?.none)
                    ForEach(Self.actions, id: \.self) { Text(Labels.action($0)).tag(String?.some($0)) }
                }
                Picker("Benutzer", selection: $query.subjectId) {
                    Text("Alle Benutzer").tag(Int64?.none)
                    ForEach(model.subjects) { Text($0.name).tag(Int64?.some($0.id)) }
                }
                Picker("Zuordnung", selection: $query.attribution) {
                    Text("Alle Zuordnungen").tag(String?.none)
                    ForEach(Self.attributions, id: \.self) { Text(Labels.attribution($0)).tag(String?.some($0)) }
                }
            }
            .pickerStyle(.menu)
            HStack(spacing: 16) {
                Toggle("Von", isOn: $useFrom).fixedSize()
                if useFrom { DatePicker("", selection: $from).labelsHidden() }
                Toggle("Bis", isOn: $useTo).fixedSize()
                if useTo { DatePicker("", selection: $to).labelsHidden() }
                Spacer()
                Button("Suchen") { Task { await load(reset: true) } }
                    .buttonStyle(.borderedProminent)
                    .foregroundStyle(Palette.accentInk.color)
            }
        }
        .onChange(of: query.serverId) { query.shareId = nil }
    }

    private func load(reset: Bool) async {
        guard let client = model.auth.client(), !isLoading else { return }
        var q = query
        q.from = useFrom ? from : nil
        q.to = useTo ? to : nil
        q.pageSize = 100
        isLoading = true
        defer { isLoading = false }
        do {
            let page: EventPage = try await client.get("/api/events", query: q.queryItems(before: reset ? nil : nextCursor))
            items = reset ? page.items : items + page.items
            nextCursor = page.nextCursor
            errorText = nil
        } catch is CancellationError {
        } catch {
            errorText = error.localizedDescription
        }
    }
}
