import SwiftUI

/// Einzelne Ereigniszeile im Live-Feed, farbcodiert nach Risiko.
struct EventRowView: View {
    let event: EventDto

    /// Zeitformatierung für die Anzeige.
    private var timeDisplay: String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter.string(from: event.timestamp)
    }

    /// Datum als Zusatzinfo.
    private var dateDisplay: String {
        let formatter = DateFormatter()
        formatter.dateFormat = "dd.MM.yyyy"
        return formatter.string(from: event.timestamp)
    }

    /// Risiko-Farbe nach Spec Component 4b (Dark-first).
    private var riskColor: Color {
        guard let risk = event.riskLevel?.lowercased() else { return .secondary }
        switch risk {
        case "low":
            return Color(red: 0.15, green: 0.18, blue: 0.22) // Slate
        case "medium":
            return Color(red: 0.78, green: 0.53, blue: 0.05) // Amber
        case "high":
            return Color(red: 0.68, green: 0.05, blue: 0.05)  // Rot
        case "critical":
            return Color(red: 0.92, green: 0.10, blue: 0.10)  // Kritisch Rot
        default:
            return .secondary
        }
    }

    /// Aktion als Badge (Lesen, Schreiben, Löschen, Verschieben, Umbenennen).
    private var actionBadge: some View {
        Text(actionDisplayName)
            .font(.system(size: 9, weight: .semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 4)
            .padding(.vertical, 1)
            .background(actionBackgroundColor)
            .cornerRadius(3)
    }

    private var actionDisplayName: String {
        switch event.action.lowercased() {
        case "read": return "Lese"
        case "write", "create": return "Schreib"
        case "delete": return "Lösch"
        case "move": return "Verschieb"
        case "rename": return "Umbenenn"
        case "permissions", "permissionchange": return "Berechtig"
        default: return event.action
        }
    }

    private var actionBackgroundColor: Color {
        switch event.action.lowercased() {
        case "read": return Color.green.opacity(0.6)
        case "write", "create": return Color.blue.opacity(0.6)
        case "delete": return Color.red.opacity(0.7)
        case "move": return Color.purple.opacity(0.5)
        case "rename": return Color.pink.opacity(0.5)
        case "permissions", "permissionchange": return Color.orange.opacity(0.6)
        default: return Color.gray.opacity(0.5)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            // Kopfzeile: Zeit + Server + Risiko-Badge
            HStack {
                Text(timeDisplay)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)

                Text(event.serverName)
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                Spacer()

                // Risiko-Badge mit Farbe nach Spec 4b.
                Text(riskBadgeText)
                    .font(.caption2)
                    .fontWeight(.bold)
                    .foregroundStyle(riskColor)
            }

            // Pfad (Hauptinformation)
            Text(event.filePath)
                .font(.system(size: 12))
                .foregroundStyle(.primary)
                .lineLimit(2)
                .textSelection(.enabled)

            // Untere Zeile: Aktion-Badge + SubjectId + Score
            HStack {
                actionBadge

                Text(event.subjectId.description)
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                if let score = event.anomalyScore {
                    Text(String(format: "%.1f", score))
                        .font(.caption2)
                        .foregroundStyle(score > 0.5 ? .orange : .secondary)
                }

                if event.isSuspicious == true {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .imageScale(.small)
                }

                Spacer()

                // Datum
                Text(dateDisplay)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }

    private var riskBadgeText: String {
        switch event.riskLevel?.lowercased() {
        case "low": return "Niedrig"
        case "medium": return "Mittel"
        case "high": return "Hoch"
        case "corrupt": return "Korrupt"
        case "critical": return "Kritisch"
        default: return "— "
        }
    }
}

#Preview {
    ScrollView {
        VStack(spacing: 8) {
            EventRowView(event: sampleEvent(risk: "low", suspicious: false))
            EventRowView(event: sampleEvent(risk: "medium", suspicious: false))
            EventRowView(event: sampleEvent(risk: "high", suspicious: true))
            EventRowView(event: sampleEvent(risk: "critical", suspicious: true))
        }
        .padding()
    }
}

// MARK: Hilfsfunktionen für Preview

private func sampleEvent(risk: String?, suspicious: Bool) -> EventDto {
    EventDto(
        id: 1,
        timestamp: Date(),
        action: "write",
        filePath: "/Volumes/Projekte/2024/Dokument.pdf",
        pathTruncated: false,
        oldFilePath: nil,
        serverId: 1,
        serverName: "DATEI_SERVER",
        shareId: 1,
        shareName: "Projekte",
        attributionState: "correlated",
        correlationConfidence: 0.95,
        subjectId: 42,
        riskLevel: risk,
        anomalyScore: suspicious ? 0.85 : 0.15,
        isSuspicious: suspicious
    )
}
