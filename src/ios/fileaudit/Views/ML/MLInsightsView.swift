import SwiftUI
import Charts

/// ML-Insights-Dashboard mit Swift Charts: Balken-, Kreis-, Liniendiagramm und Tabellen.
struct MLInsightsView: View {
    @State private var viewModel = MLInsightsViewModel()

    var body: some View {
        NavigationStack {
            ZStack {
                if let error = viewModel.errorMessage {
                    Text("Fehler: \(error)")
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                        .padding()
                } else if viewModel.summary == nil && !viewModel.isLoading {
                    Text("Keine ML-Daten verfügbar.\nStellen Sie sicher, dass die Correlation-Engine aktiv ist.")
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding()
                } else {
                    dashboard
                }
            }
            .navigationTitle("ML-Insights")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button(action: { viewModel.loadSummary() }) {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(viewModel.isLoading)
                }
            }
            .overlay {
                if viewModel.isLoading { ProgressView() }
            }
            .onAppear {
                viewModel.loadSummary()
            }
        }
    }

    // MARK: - Dashboard Sections

    private var dashboard: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Kennzahlen-Zeile
                statsRow

                // Balkendiagramm: Events pro Aktion
                actionChartSection

                // Tortendiagramm: Risikostufen
                riskPieChartSection

                // Liniendiagramm: Anomalie-Trend
                anomalyTrendSection

                // Tabellen: Top verdächtige Dateien + Benutzer
                suspiciousTables
            }
            .padding()
        }
    }

    // MARK: - Stats Row

    private var statsRow: some View {
        let summary = viewModel.summary
        return VStack(alignment: .leading, spacing: 12) {
            Text("Kennzahlen")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                statCard(label: "Gesamt", value: "\(summary?.totalEvents ?? 0)")
                statCard(label: "Verdächtige Dateien", value: "\(summary?.suspiciousFileCount ?? 0)")
                statCard(label: "Verdächtige Benutzer", value: "\(summary?.suspiciousUserCount ?? 0)")
            }
        }
    }

    private func statCard(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)

            Text(value)
                .font(.system(size: 22, weight: .semibold, design: .monospaced))
                .foregroundStyle(.primary)
        }
        .frame(maxWidth: .infinity)
        .padding(12)
        .background(Color(red: 0.06, green: 0.10, blue: 0.13))
        .cornerRadius(10)
    }

    // MARK: - Action Bar Chart

    private var actionChartSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Ereignisse pro Aktion")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            if let actionCounts = viewModel.summary?.actionCounts, !actionCounts.isEmpty {
                Chart(actionBars)
            } else {
                Text("Keine Daten vorhanden.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding()
            }
        }
    }

    private var actionBars: some Chart {
        ForEach(actionChartData, id: \.action) { data in
            BarMark(
                x: .value("Aktion", data.action),
                y: .value("Anzahl", data.count)
            )
            .foregroundStyle(data.color)
            .annotation(position: .top) {
                Text("\(data.count)")
                    .font(.caption2)
                    .foregroundStyle(.primary)
            }
        }
    }

    private var actionChartData: [(action: String, count: Int, color: Color)] {
        guard let counts = viewModel.summary?.actionCounts else { return [] }
        return counts.map { action, count in
            (action: action, count: count, color: actionColorForAction(action))
        }
    }

    private func actionColorForAction(_ action: String) -> Color {
        switch action.lowercased() {
        case "create": return Color(red: 0.18, green: 0.83, blue: 0.75)   // teal
        case "update": return Color(red: 0.30, green: 0.72, blue: 0.88)    // info/sky
        case "delete": return Color(red: 0.97, green: 0.44, blue: 0.44)    // err/red
        case "rename": return Color(red: 0.96, green: 0.73, blue: 0.29)    // warn/amber
        default: return Color.gray
        }
    }

    // MARK: - Risk Pie Chart

    private var riskPieChartSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Risikostufen")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            if let riskDistribution = viewModel.summary?.riskDistribution, !riskDistribution.isEmpty {
                Chart(riskSegments)
                    .chartLegend(.hidden)
            } else {
                Text("Keine Daten vorhanden.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding()
            }
        }
    }

    private var riskSegments: some Chart {
        ForEach(riskChartData, id: \.label) { segment in
            SectorMark(
                angleAxis: .value("Stufe", segment.label),
                angleExtent: .value("Anzahl", segment.count),
                innerRadius: .ratio(0.5),
                outerRadius: .ratio(1.0)
            )
            .foregroundStyle(segment.color)
            .annotation(position: .overlay) {
                if segment.count > 0 {
                    Text("\(segment.count)")
                        .font(.caption2)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                }
            }
        }
    }

    private var riskChartData: [(label: String, count: Int, color: Color)] {
        guard let distribution = viewModel.summary?.riskDistribution else { return [] }
        return distribution.map { level, count in
            (label: level, count: count, color: riskColorForLevel(level))
        }
    }

    private func riskColorForLevel(_ level: String) -> Color {
        switch level.lowercased() {
        case "low": return Color(red: 0.50, green: 0.57, blue: 0.63)  // debug/slate
        case "medium": return Color(red: 0.96, green: 0.73, blue: 0.29) // amber
        case "high", "critical", "corrupt": return Color(red: 0.97, green: 0.44, blue: 0.44) // err
        default: return Color.gray
        }
    }

    // MARK: - Anomaly Trend Line Chart

    private var anomalyTrendSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Anomalie-Trend (24 h)")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            if !viewModel.trends.isEmpty {
                Chart(trendPoints) { point in
                    LineMark(
                        x: .value("Zeit", point.timestamp),
                        y: .value("Score", point.avgAnomalyScore)
                    )
                    .foregroundStyle(Color(red: 0.18, green: 0.83, blue: 0.75)) // teal

                    AreaMark(
                        x: .value("Zeit", point.timestamp),
                        yStart: .value("Min", 0),
                        yEnd: .value("Score", point.avgAnomalyScore)
                    )
                    .foregroundStyle(Color(red: 0.18, green: 0.83, blue: 0.75).opacity(0.15))
                }
                .chartXAxis {
                    AxisValueLabel(format: .dateTime.hour())
                }
                .chartYAxis {
                    AxisMarks(values: .stride(by: 0.25))
                }
            } else {
                Text("Keine Trenddaten vorhanden.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding()
            }
        }
    }

    private var trendPoints: [TrendPoint] {
        viewModel.trends
    }

    // MARK: - Suspicious Tables

    private var suspiciousTables: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Top 10 verdächtige Dateien
            if let files = viewModel.summary?.suspiciousFiles, !files.isEmpty {
                suspiciousFileTable(files)
            }

            // Top 10 verdächtige Benutzer
            if let users = viewModel.summary?.suspiciousUsers, !users.isEmpty {
                suspiciousUserTable(users)
            }
        }
    }

    private func suspiciousFileTable(_ files: [SuspiciousItem]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Top 10 verdächtige Dateien")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            ScrollView(.horizontal, showsIndicators: false) {
                LazyHStack(spacing: 8) {
                    ForEach(files.prefix(10)) { file in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(file.displayName)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.primary)
                                .lineLimit(2)
                                .textSelection(.enabled)

                            Text(String(format: "Score: %.2f", file.maxAnomalyScore))
                                .font(.caption2)
                                .foregroundStyle(fileScoreColor(file.maxAnomalyScore))

                            Text("\(file.eventCount) Ereignisse")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .padding(10)
                        .background(fileRiskBg(file.riskLevel))
                        .cornerRadius(8)
                        .frame(width: 160)
                    }
                }
            }
        }
    }

    private func suspiciousUserTable(_ users: [SuspiciousItem]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Top 10 verdächtige Benutzer")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            ScrollView(.horizontal, showsIndicators: false) {
                LazyHStack(spacing: 8) {
                    ForEach(users.prefix(10)) { user in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(user.displayName)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.primary)

                            Text(String(format: "Score: %.2f", user.maxAnomalyScore))
                                .font(.caption2)
                                .foregroundStyle(userScoreColor(user.maxAnomalyScore))

                            Text("\(user.eventCount) Ereignisse")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .padding(10)
                        .background(userRiskBg(user.riskLevel))
                        .cornerRadius(8)
                        .frame(width: 160)
                    }
                }
            }
        }
    }

    private func fileScoreColor(_ score: Double) -> Color {
        score > 0.7 ? Color.red : score > 0.4 ? Color.orange : Color.secondary
    }

    private func userScoreColor(_ score: Double) -> Color {
        score > 0.7 ? Color.red : score > 0.4 ? Color.orange : Color.secondary
    }

    private func fileRiskBg(_ risk: String?) -> Color {
        switch risk?.lowercased() {
        case "low": return Color(red: 0.10, green: 0.13, blue: 0.16).opacity(0.8)
        case "medium": return Color(red: 0.16, green: 0.13, blue: 0.06).opacity(0.8)
        case "high", "critical": return Color(red: 0.16, green: 0.08, blue: 0.09).opacity(0.8)
        default: return Color(red: 0.06, green: 0.10, blue: 0.13)
        }
    }

    private func userRiskBg(_ risk: String?) -> Color {
        fileRiskBg(risk)
    }
}

#Preview {
    NavigationStack {
        MLInsightsView()
    }
}
