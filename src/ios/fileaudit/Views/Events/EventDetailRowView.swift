import SwiftUI

/// Vollständige Ereignisdetails als Key/Value-Ansicht.
struct EventDetailRowView: View {
    let event: EventDto

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Header: Aktion + Risiko + Zeitstempel
                    headerSection

                    // Hauptdaten: Key/Value-Panel
                    detailPanel

                    // Zusätzliche Informationen
                    if let oldPath = event.oldFilePath, !oldPath.isEmpty {
                        oldPathSection(oldPath)
                    }

                    // Vertrauensbereich
                    trustSection
                }
                .padding()
            }
            .navigationTitle("Details")
        }
    }

    // MARK: - Header Section

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                actionBadge

                Spacer()

                Text(timestampDisplay)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
            }

            Text(event.filePath)
                .font(.system(size: 13, design: .monospaced))
                .foregroundStyle(.primary)
                .lineLimit(3)
                .textSelection(.enabled)

            Text(riskLabel)
                .font(.caption)
                .fontWeight(.bold)
                .foregroundStyle(riskColor)
        }
    }

    private var actionBadge: some View {
        Text(actionDisplayName)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(actionColor)
            .cornerRadius(6)
    }

    private var actionColor: Color {
        switch event.action.lowercased() {
        case "read": return Color.green.opacity(0.7)
        case "write", "create": return Color(red: 0.18, green: 0.83, blue: 0.75) // teal
        case "delete": return Color.red.opacity(0.8)
        case "move": return Color.purple.opacity(0.6)
        case "rename": return Color(red: 0.96, green: 0.73, blue: 0.29) // amber
        case "permissions", "permissionchange": return Color.orange.opacity(0.7)
        default: return Color.gray.opacity(0.5)
        }
    }

    private var actionDisplayName: String {
        switch event.action.lowercased() {
        case "read": return "Lesezugriff"
        case "write", "create": return "Erstellen"
        case "delete": return "Löschen"
        case "move": return "Verschieben"
        case "rename": return "Umbenennen"
        case "permissions", "permissionchange": return "Berechtigungsänderung"
        default: return event.action
        }
    }

    private var timestampDisplay: String {
        let formatter = DateFormatter()
        formatter.dateFormat = "dd.MM.yyyy HH:mm:ss"
        return formatter.string(from: event.timestamp)
    }

    // MARK: - Detail Panel (Key/Value)

    private var detailPanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Detailinformationen")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 12) {
                kvRow("Server", event.serverName)
                kvRow("Freigabe", event.shareName)
                kvRow("Datei", event.filePath)
                kvRow("Pfad abgeschnitten", pathTruncatedText)
                kvRow("Benutzer-ID", event.subjectId.description)
                kvRow("Vertrauensniveau", attributionLabel)
                kvRow("Korrelationskonfidenz", String(format: "%.0f %%", event.correlationConfidence * 100))
            }
            .font(.system(size: 12, design: .monospaced))
            .padding(12)
            .background(Color(red: 0.06, green: 0.10, blue: 0.13)) // --surface
            .cornerRadius(10)
        }
    }

    private func kvRow(_ key: String, _ value: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(key)
                .foregroundStyle(.secondary)
                .frame(width: 160, alignment: .leading)

            Text(value)
                .foregroundStyle(.primary)
        }
    }

    private var pathTruncatedText: String {
        event.pathTruncated ? "Ja" : "Nein"
    }

    private var attributionLabel: String {
        switch event.attributionState.lowercased() {
        case "correlated": return "Korreliert"
        case "unattributed": return "Nicht zugeordnet"
        case "ambiguous": return "Mehrdeutig"
        case "collision": return "Kollision"
        default: return event.attributionState
        }
    }

    // MARK: - Risk Section

    private var riskLabel: String {
        switch event.riskLevel?.lowercased() {
        case "low": return "Risikostufe: Niedrig"
        case "medium": return "Risikostufe: Mittel"
        case "high": return "Risikostufe: Hoch"
        case "critical": return "Risikostufe: Kritisch"
        case "corrupt": return "Integrität beschädigt"
        default: return "—"
        }
    }

    private var riskColor: Color {
        guard let risk = event.riskLevel?.lowercased() else { return .secondary }
        switch risk {
        case "low": return Color(red: 0.50, green: 0.57, blue: 0.63) // debug/slate
        case "medium": return Color(red: 0.96, green: 0.73, blue: 0.29) // amber
        case "high", "critical", "corrupt": return Color(red: 0.97, green: 0.44, blue: 0.44) // err
        default: return .secondary
        }
    }

    // MARK: - Optional Sections

    private func oldPathSection(_ oldPath: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Vorheriger Pfad (Umbenennung/Verschiebung)")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            Text(oldPath)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .padding(10)
                .background(Color(red: 0.06, green: 0.10, blue: 0.13))
                .cornerRadius(8)
        }
    }

    private var trustSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Verdachtsindex")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            if let score = event.anomalyScore {
                progressBar(score)
            }

            if event.isSuspicious == true {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .imageScale(.small)

                    Text("Diese Datei als verdächtig markiert.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
        }
    }

    private func progressBar(_ score: Double) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(String(format: "%.1f / 1.00", score))
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(scoreColor(score))

            GeometryReader { geometry in
                ZStack(alignment: .leading) {
                    Rectangle()
                        .fill(Color(red: 0.06, green: 0.10, blue: 0.13))
                        .frame(height: 8)
                        .cornerRadius(4)

                    Rectangle()
                        .fill(scoreColor(score))
                        .frame(width: geometry.size.width * min(max(score, 0), 1), height: 8)
                        .cornerRadius(4)
                }
            }
            .frame(height: 8)
        }
    }

    private func scoreColor(_ score: Double) -> Color {
        switch event.riskLevel?.lowercased() {
        case "low": return Color(red: 0.50, green: 0.57, blue: 0.63)
        case "medium": return Color(red: 0.96, green: 0.73, blue: 0.29)
        case "high", "critical": return Color(red: 0.97, green: 0.44, blue: 0.44)
        default: return Color.gray
        }
    }
}

#Preview {
    EventDetailRowView(event: sampleEvent())
}

private func sampleEvent() -> EventDto {
    EventDto(
        id: 1001,
        timestamp: Date(),
        action: "rename",
        filePath: "/Volumes/Projekte/Abteilung/2024/abschluss_final_neu.docx",
        pathTruncated: false,
        oldFilePath: "/Volumes/Projekte/Abteilung/2024/abschluss_temp.docx",
        serverId: 1,
        serverName: "DATEI_SERVER",
        shareId: 1,
        shareName: "Projekte",
        attributionState: "correlated",
        correlationConfidence: 0.92,
        subjectId: 17,
        riskLevel: "medium",
        anomalyScore: 0.45,
        isSuspicious: false
    )
}
