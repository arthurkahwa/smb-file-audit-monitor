import Charts
import FileAuditCore
import SwiftUI

/// Live-Feed: Sparkline, Filter (Server, Freigabe, Aktion, Risiko) und die neuesten Ereignisse.
struct LiveFeedView: View {
    @Environment(AppModel.self) private var model
    @State private var filter = LiveFeedFilter()
    @State private var selected: EventDto?

    private static let actions = ["Create", "Update", "Delete", "Rename"]

    var body: some View {
        let events = model.feed?.store.filtered(filter) ?? []
        List {
            Section {
                VolumeSparkline(buckets: model.feed?.store.volume(endingAt: .now, span: 4 * 3600, bucket: 600) ?? [])
                    .listRowBackground(Palette.surface.color)
                filters
                    .listRowBackground(Palette.surface.color)
            }
            Section {
                if events.isEmpty {
                    ContentUnavailableView(emptyTitle, systemImage: "tray", description: Text(emptyText))
                        .listRowBackground(Color.clear)
                } else {
                    ForEach(events) { event in
                        Button { selected = event } label: { EventRowView(event: event) }
                            .buttonStyle(.plain)
                            .listRowInsets(EdgeInsets())
                            .listRowBackground(Palette.surface.color)
                    }
                }
            } header: {
                MicroLabel("\(events.count) Ereignisse")
            }
        }
        .scrollContentBackground(.hidden)
        .background(Palette.bg.color)
        .navigationTitle("Live-Feed")
        .refreshable {
            await model.loadLookups()
            model.feed?.reconnectNow()
        }
        .sheet(item: $selected) { event in
            NavigationStack { EventDetailView(event: event) }
        }
    }

    private var emptyTitle: String {
        model.feed?.state == .live ? "Keine Ereignisse" : "Keine Live-Verbindung"
    }

    private var emptyText: String {
        if model.feed?.state == .live { return "Neue Dateizugriffe erscheinen hier sofort." }
        return model.feed?.lastError ?? "Verbindung wird aufgebaut …"
    }

    private var serverShares: [ShareLookupItem] {
        model.lookups.shares.filter { filter.serverId == nil || $0.serverId == filter.serverId }
    }

    private var filters: some View {
        VStack(alignment: .leading, spacing: 10) {
            PillBar(title: "Server", items: model.lookups.servers.map { ($0.id, $0.name) }, selection: $filter.serverId)
                .onChange(of: filter.serverId) { filter.shareId = nil }
            PillBar(title: "Freigabe", items: serverShares.map { ($0.id, $0.name) }, selection: $filter.shareId)
            HStack(spacing: 16) {
                Picker("Aktion", selection: $filter.action) {
                    Text("Alle").tag(String?.none)
                    ForEach(Self.actions, id: \.self) { Text(Labels.action($0)).tag(String?.some($0)) }
                }
                .pickerStyle(.segmented)
                Picker("Risiko", selection: $filter.risk) {
                    Text("Alle").tag(RiskFilter.all)
                    Text("Verdächtig").tag(RiskFilter.suspicious)
                    Text("Hohes Risiko").tag(RiskFilter.highRisk)
                }
                .pickerStyle(.segmented)
            }
        }
        .padding(.vertical, 4)
    }
}

/// Horizontal scrollende Filter-Pillen mit „Alle“.
struct PillBar: View {
    let title: String
    let items: [(Int, String)]
    @Binding var selection: Int?

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                MicroLabel(title).frame(width: 70, alignment: .leading)
                pill("Alle", isOn: selection == nil) { selection = nil }
                ForEach(items, id: \.0) { item in
                    pill(item.1, isOn: selection == item.0) { selection = item.0 }
                }
            }
        }
    }

    private func pill(_ text: String, isOn: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(text)
                .font(.dataSmall)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .foregroundStyle(isOn ? Palette.accent.color : Palette.muted.color)
                .background(isOn ? Palette.accentSoft.color : Palette.surface2.color, in: Capsule())
                .overlay(Capsule().stroke(isOn ? Palette.accent.color : Palette.border.color, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

/// Ereignisvolumen der letzten 4 Stunden aus dem Live-Puffer; verdächtige als Punkte.
struct VolumeSparkline: View {
    let buckets: [VolumeBucket]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            MicroLabel("Volumen · 4 h")
            Chart {
                ForEach(buckets) { bucket in
                    AreaMark(x: .value("Zeit", bucket.start), y: .value("Ereignisse", bucket.total))
                        .foregroundStyle(Palette.accent.color.opacity(0.25))
                        .interpolationMethod(.monotone)
                    LineMark(x: .value("Zeit", bucket.start), y: .value("Ereignisse", bucket.total))
                        .foregroundStyle(Palette.accent.color)
                        .interpolationMethod(.monotone)
                }
                ForEach(buckets.filter { $0.suspicious > 0 }) { bucket in
                    PointMark(x: .value("Zeit", bucket.start), y: .value("Verdächtig", bucket.suspicious))
                        .foregroundStyle(Palette.warn.color)
                        .symbolSize(30)
                }
            }
            .chartXAxis(.hidden)
            .chartYAxis(.hidden)
            .frame(height: 60)
            .accessibilityLabel("Ereignisvolumen der letzten vier Stunden")
        }
    }
}
