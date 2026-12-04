import FileAuditCore
import SwiftUI

/// Sicherheit & Integrität: Ledger-Status, Prüfung auf Anforderung (Admin), Historie, Dead-Letter-Zähler.
struct SecurityView: View {
    @Environment(AppModel.self) private var model
    @State private var status = Resource<LedgerStatusDto>(cacheKey: CacheKeys.ledgerStatus)
    @State private var history = Resource<LedgerHistoryDto>()
    @State private var deadLetters = Resource<DeadLetterOverview>()
    @State private var verifying = false
    @State private var message: String?

    var body: some View {
        List {
            Section { ResourceStatus(resource: status) }
                .listRowBackground(Color.clear)
            Section("Ledger") {
                ResourceContent(resource: status) { s in statusCard(s) }
                if model.isAdmin {
                    Button {
                        Task { await verify() }
                    } label: {
                        HStack {
                            if verifying { ProgressView() }
                            Text("Ledger jetzt prüfen")
                        }
                    }
                    .disabled(verifying || status.value?.configured == false)
                    .accessibilityIdentifier("security.verify")
                }
                if let message { Text(message).font(.callout).foregroundStyle(Palette.muted.color) }
            }
            .listRowBackground(Palette.surface.color)
            if let d = deadLetters.value {
                Section("Dead-Letter") {
                    LabeledContent("Offen") { Text("\(d.pending)").font(.data).foregroundStyle(d.pending > 0 ? Palette.warn.color : Palette.text.color) }
                    LabeledContent("Nachverarbeitet") { Text("\(d.replayed)").font(.data) }
                    LabeledContent("Verworfen") { Text("\(d.discarded)").font(.data) }
                }
                .listRowBackground(Palette.surface.color)
            }
            Section("Prüfhistorie") {
                ForEach(history.value?.items ?? [], id: \.self) { item in
                    HStack {
                        BadgeView(text: item.succeeded ? "OK" : "MANIPULATION",
                                  style: item.succeeded ? BadgeStyle(foreground: Palette.accent, background: Palette.accentSoft)
                                                        : BadgeStyle(foreground: Palette.err, background: Palette.errBg),
                                  pulses: !item.succeeded)
                        VStack(alignment: .leading) {
                            Text(item.verifiedOn.formatted(date: .abbreviated, time: .standard)).font(.data)
                            Text("\(item.triggerType) · \(item.digestSource ?? "–") · \(item.durationMs) ms")
                                .font(.dataSmall).foregroundStyle(Palette.muted.color)
                            if let detail = item.failureDetail { Text(detail).font(.dataSmall).foregroundStyle(Palette.err.color) }
                        }
                    }
                }
                if history.value?.items.isEmpty ?? true {
                    Text("Noch keine Prüfungen.").foregroundStyle(Palette.muted.color)
                }
            }
            .listRowBackground(Palette.surface.color)
        }
        .scrollContentBackground(.hidden)
        .background(Palette.bg.color)
        .navigationTitle("Sicherheit")
        .task { await reload() }
        .refreshable { await reload() }
        .onChange(of: model.feed?.lastVerification) { Task { await reload() } }
    }

    private func statusCard(_ s: LedgerStatusDto) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: s.result == .tamperDetected ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
                    .font(.title)
                    .foregroundStyle(s.result == .tamperDetected ? Palette.err.color : (s.result == .passed ? Palette.accent.color : Palette.muted.color))
                Text(resultText(s)).font(.title3.weight(.semibold))
            }
            LabeledContent("Zuletzt geprüft") { Text(s.lastVerifiedOn?.formatted(date: .abbreviated, time: .standard) ?? "nie").font(.data) }
            LabeledContent("Digest-Quelle") { Text(s.digestSource ?? "–").font(.data) }
            LabeledContent("Nächste Prüfung") { Text(s.nextScheduledVerification?.formatted(date: .abbreviated, time: .shortened) ?? "–").font(.data) }
            if let detail = s.lastFailureDetail { Text(detail).font(.dataSmall).foregroundStyle(Palette.err.color) }
            if !s.configured { Text("Die Ledger-Verifikation ist nicht konfiguriert.").font(.callout).foregroundStyle(Palette.warn.color) }
        }
        .padding(.vertical, 4)
    }

    private func resultText(_ s: LedgerStatusDto) -> String {
        switch s.result {
        case .passed: "Ledger unverändert"
        case .tamperDetected: "Manipulation erkannt"
        case .unknown: "Noch nicht geprüft"
        }
    }

    private func reload() async {
        await status.load(model) { try await $0.get("/api/ledger/status") }
        await history.load(model) { try await $0.get("/api/ledger/history", query: [URLQueryItem(name: "pageSize", value: "20")]) }
        await deadLetters.load(model) { try await $0.get("/api/deadletters") }
    }

    private func verify() async {
        guard let client = model.auth.client() else { return }
        verifying = true
        defer { verifying = false }
        do {
            try await client.send("POST", "/api/ledger/verify")
            message = "Prüfung gestartet. Das Ergebnis erscheint hier und als Live-Meldung."
            try? await Task.sleep(for: .seconds(3))
            await reload()
        } catch {
            message = error.localizedDescription
        }
    }
}

/// Vollbild-Alarm bei `LedgerTamperAlert` über den Hub – unabhängig von der aktiven Ansicht.
struct TamperAlertView: View {
    let alert: LedgerVerificationDto
    let onAcknowledge: () -> Void

    var body: some View {
        ZStack {
            Palette.errBg.color.ignoresSafeArea()
            VStack(spacing: 20) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.system(size: 72))
                    .foregroundStyle(Palette.err.color)
                    .symbolEffectPulse(active: true)
                Text("Ledger-Manipulation erkannt")
                    .font(.largeTitle.weight(.bold))
                    .foregroundStyle(Palette.err.color)
                Text("Die Integritätsprüfung des Audit-Ledgers ist fehlgeschlagen. Vorgehen laut Sicherheitsleitfaden einleiten.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(Palette.text.color)
                    .frame(maxWidth: 520)
                VStack(alignment: .leading, spacing: 6) {
                    LabeledContent("Zeitpunkt") { Text(alert.verifiedOn.formatted(date: .abbreviated, time: .standard)).font(.data) }
                    LabeledContent("Auslöser") { Text(alert.triggerType).font(.data) }
                    LabeledContent("Digest-Quelle") { Text(alert.digestSource ?? "–").font(.data) }
                    if let detail = alert.failureDetail { Text(detail).font(.data).foregroundStyle(Palette.err.color) }
                }
                .frame(maxWidth: 520)
                .panel()
                Button("Zur Kenntnis genommen", action: onAcknowledge)
                    .buttonStyle(.borderedProminent)
                    .tint(Palette.err.color)
                    .accessibilityIdentifier("tamper.acknowledge")
            }
            .padding(32)
        }
        .sensoryFeedback(.error, trigger: alert)
    }
}
