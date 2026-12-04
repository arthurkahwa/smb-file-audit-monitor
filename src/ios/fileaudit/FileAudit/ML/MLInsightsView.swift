import Charts
import FileAuditCore
import SwiftUI

/// Daten der ML-Ansicht (ein Abruf je Endpunkt, gemeinsam gecacht).
struct MlDashboard: Codable, Sendable {
    var summary: MlSummary
    var trends: [TrendPoint]
    var topRisky: [RiskyFile]
    var topUsers: [TopUser]
    var threshold: Double?
}

/// ML-Insights mit Swift Charts (keine Fremdbibliotheken); Farben aus der gemeinsamen Palette.
struct MLInsightsView: View {
    @Environment(AppModel.self) private var model
    @State private var resource = Resource<MlDashboard>(cacheKey: CacheKeys.mlSummary)
    @State private var range = TrendRange.day
    @State private var selectedHour: Date?

    private let columns = [GridItem(.adaptive(minimum: 420), spacing: 16)]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                ResourceStatus(resource: resource)
                ResourceContent(resource: resource) { data in
                    counters(data.summary)
                    trendCard(data.trends)
                    LazyVGrid(columns: columns, spacing: 16) {
                        riskCard(data.summary)
                        actionCard(data.summary)
                        serverCard(data.summary)
                        usersCard(data.topUsers, threshold: data.threshold)
                    }
                    riskyFilesCard(data.topRisky)
                }
            }
            .padding(20)
        }
        .background(Palette.bg.color)
        .navigationTitle("ML-Insights")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Picker("Zeitraum", selection: $range) {
                    Text("24 h").tag(TrendRange.day)
                    Text("48 h").tag(TrendRange.twoDays)
                    Text("7 Tage").tag(TrendRange.week)
                }
                .pickerStyle(.segmented)
            }
        }
        .task(id: range) { await reload() }
        .refreshable { await reload() }
    }

    private func reload() async {
        let hours = range.hours
        await resource.load(model) { client in
            async let summary: MlSummary = client.get("/api/ml/summary")
            async let trends: [TrendPoint] = client.get("/api/ml/trends", query: [URLQueryItem(name: "hours", value: String(hours))])
            async let risky: [RiskyFile] = client.get("/api/ml/top-risky", query: [URLQueryItem(name: "limit", value: "10")])
            async let users: [TopUser] = client.get("/api/ml/top-users", query: [URLQueryItem(name: "limit", value: "10")])
            let display: EventDisplayDto? = try? await client.get("/api/events/display")
            return try await MlDashboard(summary: summary, trends: trends, topRisky: risky, topUsers: users,
                                         threshold: display?.anomalyScoreThreshold)
        }
    }

    // MARK: - Karten

    private func counters(_ s: MlSummary) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 12) {
                CounterCard(title: "Ereignisse heute", value: s.todayCount, edge: Palette.accent)
                CounterCard(title: "Verdächtig", value: s.suspiciousCount, edge: Palette.warn)
                CounterCard(title: "Hohes Risiko", value: s.highRiskCount, edge: Palette.err, pulses: s.highRiskCount > 0)
                CounterCard(title: "Server online", value: Int64(s.serversOnline), edge: Palette.info)
            }
        }
    }

    private func trendCard(_ trends: [TrendPoint]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            MicroLabel("Ereignisvolumen")
            Chart {
                ForEach(trends) { point in
                    AreaMark(x: .value("Stunde", point.hour), y: .value("Ereignisse", point.total))
                        .foregroundStyle(Palette.accent.color.opacity(0.2))
                        .interpolationMethod(.monotone)
                    LineMark(x: .value("Stunde", point.hour), y: .value("Ereignisse", point.total))
                        .foregroundStyle(Palette.accent.color)
                        .interpolationMethod(.monotone)
                }
                ForEach(trends.filter { $0.suspicious > 0 }) { point in
                    PointMark(x: .value("Stunde", point.hour), y: .value("Verdächtig", point.suspicious))
                        .foregroundStyle(Palette.warn.color)
                        .symbolSize(40)
                }
                ForEach(trends.filter { $0.highRisk > 0 }) { point in
                    PointMark(x: .value("Stunde", point.hour), y: .value("Hohes Risiko", point.highRisk))
                        .foregroundStyle(Palette.err.color)
                        .symbolSize(40)
                }
                if let selectedHour, let point = trends.first(where: { $0.hour == selectedHour }) {
                    RuleMark(x: .value("Stunde", point.hour))
                        .foregroundStyle(Palette.muted.color)
                        .annotation(position: .top, overflowResolution: .init(x: .fit, y: .disabled)) {
                            Text("\(point.hour.formatted(date: .omitted, time: .shortened)): \(point.total) · \(point.suspicious) verdächtig")
                                .font(.dataSmall)
                                .padding(4)
                                .background(Palette.elev.color, in: RoundedRectangle(cornerRadius: 4))
                        }
                }
            }
            .chartXSelection(value: $selectedHour)
            .chartXAxis { AxisMarks(values: .stride(by: .hour, count: range == .week ? 24 : 3)) }
            .frame(height: 220)
            .animation(.easeInOut, value: trends)
            .sensoryFeedback(.selection, trigger: selectedHour)
            legend([("Ereignisse", Palette.accent), ("Verdächtig", Palette.warn), ("Hohes Risiko", Palette.err)])
        }
        .panel()
    }

    private func riskCard(_ s: MlSummary) -> some View {
        let total = s.riskSlices.reduce(0) { $0 + $1.count }
        return VStack(alignment: .leading, spacing: 8) {
            MicroLabel("Risikoverteilung heute")
            Chart(s.riskSlices) { slice in
                SectorMark(angle: .value("Anzahl", slice.count), innerRadius: .ratio(0.6), angularInset: 1.5)
                    .foregroundStyle(by: .value("Risiko", Labels.risk(slice.label)))
                    .cornerRadius(4)
            }
            .chartForegroundStyleScale(domain: s.riskSlices.map { Labels.risk($0.label) },
                                       range: [Palette.debug.color, Palette.warn.color, Palette.err.color, Palette.err.color.opacity(0.7)])
            .chartBackground { _ in
                VStack {
                    Text("\(total)").font(.system(size: 25, weight: .bold, design: .monospaced))
                    MicroLabel("bewertet")
                }
            }
            .frame(height: 220)
        }
        .panel()
    }

    private func actionCard(_ s: MlSummary) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            MicroLabel("Aktionen heute")
            Chart(s.actionBars) { bar in
                BarMark(x: .value("Anzahl", bar.count), y: .value("Aktion", Labels.action(bar.label)))
                    .foregroundStyle(Semantics.action(bar.label).foreground.color)
                    .annotation(position: .trailing) { Text("\(bar.count)").font(.dataSmall).foregroundStyle(Palette.muted.color) }
            }
            .frame(height: 220)
        }
        .panel()
    }

    private func serverCard(_ s: MlSummary) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            MicroLabel("Server heute")
            Chart {
                ForEach(s.byServer) { server in
                    BarMark(x: .value("Server", server.name), y: .value("Anzahl", server.eventCount))
                        .foregroundStyle(by: .value("Art", "Ereignisse"))
                        .position(by: .value("Art", "Ereignisse"))
                    BarMark(x: .value("Server", server.name), y: .value("Anzahl", server.suspiciousCount))
                        .foregroundStyle(by: .value("Art", "Verdächtig"))
                        .position(by: .value("Art", "Verdächtig"))
                }
            }
            .chartForegroundStyleScale(["Ereignisse": Palette.info.color, "Verdächtig": Palette.warn.color])
            .frame(height: 220)
        }
        .panel()
    }

    private func usersCard(_ users: [TopUser], threshold: Double?) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            MicroLabel("Auffälligste Subjekte (Pseudonym, Ø-Score)")
            if users.isEmpty {
                Text("Noch keine Bewertungen.").font(.callout).foregroundStyle(Palette.muted.color).frame(height: 200)
            } else {
                Chart {
                    ForEach(users) { user in
                        BarMark(x: .value("Score", user.avgScore), y: .value("Subjekt", "#\(user.subjectId)"))
                            .foregroundStyle(scoreColor(user.avgScore, threshold: threshold))
                            .annotation(position: .trailing) {
                                Text(user.avgScore.formatted(.number.precision(.fractionLength(2)))).font(.dataSmall)
                                    .foregroundStyle(Palette.muted.color)
                            }
                    }
                    if let threshold {
                        RuleMark(x: .value("Schwelle", threshold))
                            .foregroundStyle(Palette.err.color.opacity(0.6))
                            .lineStyle(StrokeStyle(dash: [6, 3]))
                    }
                }
                .chartXScale(domain: 0...1)
                .frame(height: CGFloat(max(users.count, 3)) * 30)
            }
        }
        .panel()
    }

    private func riskyFilesCard(_ files: [RiskyFile]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            MicroLabel("Dateien mit höchstem Risiko")
            if files.isEmpty {
                Text("Keine auffälligen Dateien.").font(.callout).foregroundStyle(Palette.muted.color)
            }
            ForEach(files) { file in
                HStack(spacing: 10) {
                    RoundedRectangle(cornerRadius: 1).fill(Semantics.riskEdge(file.riskLevel)?.color ?? .clear).frame(width: 3)
                    Text(file.filePath).font(.data).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Text("Subjekt \(file.subjectId)").font(.dataSmall).foregroundStyle(Palette.muted.color)
                    Text(file.score.formatted(.number.precision(.fractionLength(2)))).font(.data).monospacedDigit()
                    RiskBadge(level: file.riskLevel)
                }
                .frame(minHeight: 28)
            }
        }
        .panel()
    }

    private func scoreColor(_ score: Double, threshold: Double?) -> Color {
        if score >= (threshold ?? 0.75) { return Palette.err.color }
        if score >= 0.5 { return Palette.warn.color }
        return Palette.info.color
    }

    private func legend(_ entries: [(String, ColorToken)]) -> some View {
        HStack(spacing: 14) {
            ForEach(entries, id: \.0) { entry in
                HStack(spacing: 4) {
                    Circle().fill(entry.1.color).frame(width: 8, height: 8)
                    Text(entry.0).font(.caption).foregroundStyle(Palette.muted.color)
                }
            }
        }
    }
}

/// Kennzahlkarte mit farbigem linkem Rand (Spec 4b, Stat card).
struct CounterCard: View {
    let title: String
    let value: Int64
    let edge: ColorToken
    var pulses = false

    var body: some View {
        HStack(spacing: 0) {
            Rectangle().fill(edge.color).frame(width: 3)
            VStack(alignment: .leading, spacing: 6) {
                MicroLabel(title)
                Text("\(value)")
                    .font(.system(size: 25, weight: .bold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(Palette.text.color)
                    .symbolEffectPulse(active: pulses)
            }
            .padding(14)
            Spacer(minLength: 0)
        }
        .frame(minWidth: 180)
        .background(Palette.surface2.color, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Palette.border.color))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .accessibilityElement(children: .combine)
    }
}
