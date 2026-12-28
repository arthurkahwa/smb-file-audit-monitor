import FileAuditCore
import SwiftUI

/// Ereigniszeile: linker Rand in Risikofarbe, Zeit, Aktion, Pfad, Server/Freigabe, Benutzer (Klarname), Risiko.
struct EventRowView: View {
    let event: EventDto

    var body: some View {
        HStack(spacing: 0) {
            Rectangle()
                .fill(Semantics.riskEdge(event.riskLevel)?.color ?? .clear)
                .frame(width: 3)
            HStack(alignment: .top, spacing: 12) {
                Text(event.timestamp, format: .dateTime.hour().minute().second())
                    .font(.dataSmall)
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted.color)
                    .frame(width: 70, alignment: .leading)
                ActionBadge(action: event.action)
                    .frame(width: 104, alignment: .leading)
                VStack(alignment: .leading, spacing: 3) {
                    Text(event.filePath)
                        .font(.data)
                        .foregroundStyle(Palette.text.color)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text("\(event.serverName) · \(event.shareName) · \(event.subjectLabel)")
                        .font(.dataSmall)
                        .foregroundStyle(Palette.muted.color)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                RiskBadge(level: event.riskLevel)
            }
            .padding(.vertical, 10)
            .padding(.horizontal, 12)
        }
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

/// Detailansicht eines Ereignisses (Schlüssel/Wert, Mono).
struct EventDetailView: View {
    let event: EventDto
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            row("Ereignis-Id", "\(event.id)")
            row("Zeitpunkt", event.timestamp.formatted(date: .numeric, time: .standard))
            row("Aktion", Labels.action(event.action))
            row("Pfad", event.filePath + (event.pathTruncated ? " (gekürzt)" : ""))
            if let old = event.oldFilePath { row("Vorheriger Pfad", old) }
            row("Server", event.serverName)
            row("Freigabe", event.shareName)
            row("Benutzer", event.subjectLabel)
            row("Subjekt-Id (Pseudonym)", "\(event.subjectId)")
            row("Zuordnung", "\(Labels.attribution(event.attributionState)) · \(event.correlationConfidence.formatted(.percent.precision(.fractionLength(0))))")
            row("Risiko", event.riskLevel.map(Labels.risk) ?? "nicht bewertet")
            if let score = event.anomalyScore { row("Anomalie-Score", score.formatted(.number.precision(.fractionLength(3)))) }
            if event.isSuspicious == true { row("Einstufung", "Verdächtig") }
        }
        .navigationTitle("Ereignis \(event.id)")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Fertig") { dismiss() } } }
    }

    private func row(_ key: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            MicroLabel(key)
            Text(value).font(.data).foregroundStyle(Palette.text.color).textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }
}
