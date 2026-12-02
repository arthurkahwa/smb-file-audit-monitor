import SwiftUI

/// Sicherheitsansicht: LEDGER-Integritätsstatus und SQL-Readiness.
struct SecurityView: View {
    @State private var viewModel = SecurityViewModel()
    @State private var isVerifying = false

    var body: some View {
        NavigationStack {
            ZStack {
                if let error = viewModel.errorMessage {
                    Text("Fehler: \(error)")
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                        .padding()
                } else if viewModel.ledgerStatus == nil && !viewModel.isLoading {
                    Text("Keine Ledger-Daten verfügbar.\nStellen Sie sicher, dass die Ledger-Verifikation konfiguriert ist.")
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding()
                } else {
                    securityDashboard
                }
            }
            .navigationTitle("Sicherheit")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button(action: {
                        if isVerifying { return }
                        isVerifying = true
                        Task {
                            await triggerVerification()
                            await viewModel.loadStatus()
                            isVerifying = false
                        }
                    }) {
                        Image(systemName: "shield.checkered")
                    }
                    .disabled(viewModel.isLoading || isVerifying)
                    .help("Ledger-Verifikation auslösen")
                }
            }
            .overlay {
                if viewModel.isLoading { ProgressView() }
            }
            .onAppear {
                viewModel.loadStatus()
            }
            .sheet(isPresented: $viewModel.showTamperAlert) {
                TamperAlertView()
            }
        }
    }

    // MARK: - Security Dashboard

    private var securityDashboard: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // LEDGER-Integritätsstatus
                ledgerStatusSection

                // SQL-Readiness
                sqlSection

                // Verifikationsverlauf (Zusammenfassung)
                verificationInfoSection

                // Button: Verifikation auslösen
                verifyButton
            }
            .padding()
        }
    }

    private var ledgerStatusSection: some View {
        let status = viewModel.ledgerStatus
        return VStack(alignment: .leading, spacing: 12) {
            Text("LEDGER-Integrität")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                // Status-Pegel.
                statusPill(status)

                // Details.
                VStack(alignment: .leading, spacing: 6) {
                    kv("Verifiziert am", status?.verifiedOn?.description ?? "—")
                    kv("Quelle", status?.digestSource ?? "—")

                    if let nextDate = status?.nextVerificationOn {
                        kv("Nächste Prüfung", nextDate.description)
                    }

                    kv("Status", statusVerificationLabel)

                    kv("Aktiviert", status?.enabled == true ? "Ja" : "Nein")

                    if let detail = status?.failureDetail {
                        failureDetailText(detail)
                    }
                }
                .font(.system(size: 12, design: .monospaced))
            }
        }
    }

    private func statusPill(_ status: LedgerStatus?) -> some View {
        let result = status?.verificationResult ?? "Unknown"
        let (label, color) = verificationColors(result)
        return VStack(alignment: .leading, spacing: 4) {
            Circle()
                .fill(color)
                .frame(width: 14, height: 14)

            Text(label)
                .font(.caption)
                .fontWeight(.bold)
                .foregroundStyle(color)
        }
    }

    private func kv(_ key: String, _ value: String) -> some View {
        HStack(spacing: 6) {
            Text(key)
                .foregroundStyle(.secondary)

            Text(value)
                .foregroundStyle(.primary)
        }
    }

    private func failureDetailText(_ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Fehlerdetails:")
                .font(.caption)
                .foregroundStyle(.red)

            Text(detail)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.red.opacity(0.9))
                .textSelection(.enabled)
        }
    }

    private var statusVerificationLabel: String {
        guard let result = viewModel.ledgerStatus?.verificationResult else { return "— " }
        switch result {
        case "Passed": return "Bestanden"
        case "TamperDetected": return "Manipulation erkannt!"
        case "Unknown": return "Unbekannt"
        default: return result
        }
    }

    private func verificationColors(_ result: String) -> (label: String, color: Color) {
        switch result {
        case "Passed": return ("Bestanden", Color(red: 0.18, green: 0.83, blue: 0.75))
        case "TamperDetected": return ("Manipulation!", Color.red)
        case "Unknown": return ("Unbekannt", Color.gray)
        default: return (result, Color.gray)
        }
    }

    // MARK: - SQL Section

    private var sqlSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Datenbank-Verbindung")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            HStack {
                Circle()
                    .fill(viewModel.sqlReady == true ? Color.green : viewModel.sqlReady == false ? Color.red : Color.gray)
                    .frame(width: 10, height: 10)

                Text(viewModel.sqlReady == true ? "SQL erreichbar" : viewModel.sqlReady == false ? "SQL nicht erreichbar" : "Prüfe...")
                    .font(.caption)
                    .foregroundStyle(viewModel.sqlReady == true ? .green : viewModel.sqlReady == false ? .red : .secondary)
            }
        }
    }

    // MARK: - Verification Info

    private var verificationInfoSection: some View {
        let status = viewModel.ledgerStatus
        return VStack(alignment: .leading, spacing: 8) {
            Text("Verifikationsinformationen")
                .font(.caption)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)

            if let status = status {
                infoText("Integritätsprüfung: \(status.verificationResult)")
                if let verifiedOn = status.verifiedOn {
                    infoText("Letzte Prüfung: \(formattedDate(verifiedOn))")
                }
                if let nextOn = status.nextVerificationOn {
                    infoText("Nächste Prüfung: \(formattedDate(nextOn))")
                }
                infoText("Digest-Quelle: \(status.digestSource ?? "—")")
                infoText("Status: \(status.enabled ? "Aktiv" : "Inaktiv")")
            }
        }
        .font(.system(size: 11, design: .monospaced))
        .foregroundStyle(.secondary)
    }

    private func infoText(_ text: String) -> some View {
        Text(text)
    }

    private func formattedDate(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "dd.MM.yyyy HH:mm:ss"
        return formatter.string(from: date)
    }

    // MARK: - Verify Button

    private var verifyButton: some View {
        Button(action: {
            Task {
                await triggerVerification()
                await viewModel.loadStatus()
            }
        }) {
            HStack {
                Image(systemName: "shield.checkered")
                Text("Ledger-Verifikation neu starten")
            }
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity)
            .padding()
            .background(Color(red: 0.18, green: 0.83, blue: 0.75))
            .cornerRadius(10)
        }
        .disabled(viewModel.isLoading || isVerifying)
    }

    /// Löst eine Ledger-Verifikation auf dem Server aus.
    private func triggerVerification() async {
        guard let url = URL(string: serverUrl.appending("/api/ledger/verify")) else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        applyToken(to: &request)

        do {
            let (_, response) = try await URLSession.shared.data(for: request)
            debugPrint("Verifikation ausgelöst: \(response.response?.statusCode ?? 0)")
        } catch {
            debugPrint("Verifikationsfehler: \(error.localizedDescription)")
        }
    }

    private func applyToken(to request: inout URLRequest) {
        guard let token = viewModel.token else { return }
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    }
}

#Preview {
    NavigationStack {
        SecurityView()
    }
}
