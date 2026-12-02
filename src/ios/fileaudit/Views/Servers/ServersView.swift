import SwiftUI

/// Server-Übersicht: Liste aller Dateiserver mit Gesundheitsstatus.
struct ServersView: View {
    @State private var viewModel = ServersViewModel()
    @State private var selectedServerId: Int? = nil

    var onServerSelected: (Int) -> Void

    var body: some View {
        NavigationStack {
            ZStack {
                if let error = viewModel.errorMessage {
                    Text("Fehler: \(error)")
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                        .padding()
                } else if viewModel.servers.isEmpty && !viewModel.isLoading {
                    Text("Keine Server konfiguriert.")
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding()
                } else {
                    serverList
                }
            }
            .navigationTitle("Server")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button(action: { viewModel.loadServers() }) {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(viewModel.isLoading)
                }
            }
            .overlay {
                if viewModel.isLoading { ProgressView() }
            }
            .onAppear {
                viewModel.loadServers()
            }
        }
    }

    // MARK: - Server List

    private var serverList: some View {
        List(viewModel.servers) { server in
            NavigationLink(value: server.id) {
                serverRow(server)
            }
        }
        .listStyle(.plain)
        .navigationDestination(item: $selectedServerId) { id in
            SharesView(serverId: id)
        }
    }

    private func serverRow(_ server: ServerSummary) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(server.displayName.isEmpty ? server.name : server.displayName)
                    .font(.headline)
                    .foregroundStyle(.primary)

                Spacer()

                statusBadge(server)
            }

            HStack(spacing: 16) {
                eventStat(label: "Ereignisse", value: server.eventCount)
                Spacer()
                eventStat(label: "Verdächtig", value: server.suspiciousEventCount)

                Spacer()

                dbStatus(server)
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }

    private func statusBadge(_ server: ServerSummary) -> some View {
        HStack(spacing: 4) {
            Circle()
                .fill(server.isOnline ? Color.green : Color.red)
                .frame(width: 8, height: 8)

            Text(server.isOnline ? "Online" : "Offline")
                .font(.caption2)
                .fontWeight(.semibold)
                .foregroundStyle(server.isOnline ? .green : .red)
        }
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

    private func dbStatus(_ server: ServerSummary) -> some View {
        HStack(spacing: 3) {
            Image(systemName: server.dbWriteOk ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(server.dbWriteOk ? .green : .red)
                .imageScale(.small)
        }
        .help(server.dbWriteOk ? "Datenbankschreibzugriff OK" : "Datenbankschreibzugriff fehlgeschlagen")
    }
}

#Preview {
    NavigationStack {
        ServersView(onServerSelected: { _ in })
    }
}
