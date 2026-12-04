import FileAuditCore
import SwiftUI

/// Freigaben, nach Server gruppiert, mit Audit-Status und Abdeckung. Administratoren können per Wischen
/// (de)aktivieren und Anzeigename/Lese-Auditing bearbeiten. Neue Freigaben werden in der Web-Konsole angelegt
/// (die Web-App bietet dafür keinen API-Endpunkt).
struct SharesView: View {
    var serverId: Int?
    var title = "Freigaben"

    @Environment(AppModel.self) private var model
    @State private var resource = Resource<[ShareDto]>()
    @State private var editing: ShareDto?
    @State private var actionError: String?

    var body: some View {
        List {
            Section { ResourceStatus(resource: resource) }
                .listRowBackground(Color.clear)
            ResourceContent(resource: resource) { shares in
                if shares.isEmpty {
                    ContentUnavailableView("Keine Freigaben", systemImage: "folder", description: Text("Für diesen Server sind keine Freigaben erfasst."))
                }
                ForEach(ShareDto.groupedByServer(shares)) { group in
                    Section {
                        ForEach(group.shares) { share in
                            Button { if model.isAdmin { editing = share } } label: { ShareRow(share: share) }
                                .buttonStyle(.plain)
                                .listRowBackground(Palette.surface.color)
                                .swipeActions(edge: .trailing) {
                                    if model.isAdmin {
                                        Button(share.isEnabled ? "Deaktivieren" : "Aktivieren") {
                                            update(share, UpdateShareDto(isEnabled: !share.isEnabled))
                                        }
                                        .tint(share.isEnabled ? Palette.debug.color : Palette.accent.color)
                                    }
                                }
                        }
                    } header: {
                        MicroLabel(group.serverName)
                    }
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Palette.bg.color)
        .navigationTitle(title)
        .task { await reload() }
        .refreshable { await reload() }
        .sheet(item: $editing) { share in
            NavigationStack { ShareEditView(share: share) { update(share, $0) } }
        }
        .alert("Aktion fehlgeschlagen", isPresented: .constant(actionError != nil)) {
            Button("OK") { actionError = nil }
        } message: {
            Text(actionError ?? "")
        }
    }

    private func reload() async {
        let query = serverId.map { [URLQueryItem(name: "serverId", value: String($0))] } ?? []
        await resource.load(model) { try await $0.get("/api/shares", query: query) }
    }

    private func update(_ share: ShareDto, _ change: UpdateShareDto) {
        Task {
            do {
                try await model.auth.client()?.send("PUT", "/api/shares/\(share.id)", body: change)
                await reload()
            } catch {
                actionError = error.localizedDescription
            }
        }
    }
}

struct ShareRow: View {
    let share: ShareDto

    private var auditStyle: BadgeStyle {
        switch share.audit.severity {
        case "Critical": BadgeStyle(foreground: Palette.err, background: Palette.errBg)
        case "Warning": BadgeStyle(foreground: Palette.warn, background: Palette.warnBg)
        default: BadgeStyle(foreground: Palette.accent, background: Palette.accentSoft)
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Circle()
                .fill(share.isEnabled ? Palette.accent.color : Palette.debug.color)
                .frame(width: 10, height: 10)
                .padding(.top, 5)
                .accessibilityLabel(share.isEnabled ? "Aktiv" : "Deaktiviert")
            VStack(alignment: .leading, spacing: 4) {
                Text(share.displayName).font(.headline).foregroundStyle(Palette.text.color)
                Text(share.uncPath).font(.dataSmall).foregroundStyle(Palette.muted.color)
                HStack(spacing: 14) {
                    labeled("Letztes Ereignis", share.lastEventOn.map { $0.formatted(.relative(presentation: .named)) } ?? "–")
                    labeled("Abgedeckt bis", share.coverageOn.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "–")
                    labeled("Lese-Audit", share.enableReadAuditing ? "an" : "aus")
                }
            }
            Spacer()
            BadgeView(text: share.audit.state, style: auditStyle)
        }
        .padding(.vertical, 4)
        .contentShape(Rectangle())
    }

    private func labeled(_ key: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            MicroLabel(key)
            Text(value).font(.dataSmall).foregroundStyle(Palette.text.color)
        }
    }
}

/// Bearbeiten einer Freigabe (nur Administratoren).
struct ShareEditView: View {
    let share: ShareDto
    let onSave: (UpdateShareDto) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var displayName = ""
    @State private var isEnabled = true
    @State private var readAuditing = false

    var body: some View {
        Form {
            Section("Freigabe") {
                LabeledContent("Pfad") { Text(share.uncPath).font(.data) }
                LabeledContent("Server") { Text(share.serverName).font(.data) }
                TextField("Anzeigename", text: $displayName)
            }
            Section {
                Toggle("Überwachung aktiv", isOn: $isEnabled)
                Toggle("Lesezugriffe protokollieren", isOn: $readAuditing)
            }
        }
        .navigationTitle(share.displayName)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Abbrechen") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Sichern") {
                    let name = displayName.trimmingCharacters(in: .whitespaces)
                    onSave(UpdateShareDto(displayName: name == share.displayName || name.isEmpty ? nil : name,
                                          isEnabled: isEnabled == share.isEnabled ? nil : isEnabled,
                                          enableReadAuditing: readAuditing == share.enableReadAuditing ? nil : readAuditing))
                    dismiss()
                }
            }
        }
        .onAppear {
            displayName = share.displayName
            isEnabled = share.isEnabled
            readAuditing = share.enableReadAuditing
        }
    }
}
