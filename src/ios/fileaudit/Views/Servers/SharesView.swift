import SwiftUI

/// Freigaben-Übersicht für einen ausgewählten Server.
struct SharesView: View {
    let serverId: Int
    @State private var viewModel = SharesViewModel(serverId: 0)

    var body: some View {
        ZStack {
            if let error = viewModel.errorMessage {
                Text("Fehler: \(error)")
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .padding()
            } else if viewModel.shares.isEmpty && !viewModel.isLoading {
                Text("Keine Freigaben für diesen Server.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding()
            } else {
                shareList
            }
        }
        .navigationTitle(getServerName())
        .onAppear {
            viewModel.loadShares()
        }
    }

    // MARK: - Share List

    private var shareList: some View {
        List(viewModel.shares) { share in
            shareRow(share)
        }
        .listStyle(.plain)
        .refreshable {
            await viewModel.loadShares()
        }
        .overlay {
            if viewModel.isLoading { ProgressView() }
        }
    }

    private func shareRow(_ share: ShareSummary) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(share.displayName.isEmpty ? share.name : share.displayName)
                .font(.headline)
                .foregroundStyle(.primary)

            // Aktivitäts-Beschriftung
            HStack(spacing: 16) {
                eventStat(label: "Ereignisse", value: share.eventCount)
                Spacer()
                eventStat(label: "Verdächtig", value: share.suspiciousEventCount)

                Spacer()

                auditingStatus(share)
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }

    private func eventStat(label: String, value: Int) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .foregroundStyle(.secondary)

            Text("\(value)")
                .font(.system(size: 16, weight: .semibold, design: .monospaced))
                .foregroundStyle(.primary)
        }
    }

    private func auditingStatus(_ share: ShareSummary) -> some View {
        HStack(spacing: 3) {
            Image(systemName: share.enableReadAuditing ? "eye.fill" : "eye.slash")
                .foregroundStyle(share.enableReadAuditing ? .green : .orange)
                .imageScale(.small)
        }
        .help(share.enableReadAuditing ? "Leseauditorie aktiv" : "Leseauditorie inaktiv")
    }

    /// Fragt den Server-Namen aus der Server-Liste ab (kann über den Parents-State erweitert werden).
    private func getServerName() -> String {
        "Server \(serverId)"
    }
}

#Preview {
    NavigationStack {
        SharesView(serverId: 1)
    }
}
