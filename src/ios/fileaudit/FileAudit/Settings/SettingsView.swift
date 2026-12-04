import FileAuditCore
import SwiftUI

/// Einstellungen: Server, angemeldeter Benutzer, Rollen, Abmelden.
/// Ein Serverwechsel erfolgt über Abmelden und erneute Anmeldung mit der neuen URL.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var confirmSignOut = false

    var body: some View {
        List {
            if let session = model.session {
                Section("Server") {
                    LabeledContent("Web-App") { Text(session.address.displayString).font(.data) }
                    if Preferences.managedServerURL != nil {
                        Text("Vom Gerätemanagement vorgegeben.").font(.caption).foregroundStyle(Palette.faint.color)
                    }
                }
                Section("Anmeldung") {
                    LabeledContent("Benutzer") { Text(session.displayName).font(.data) }
                    LabeledContent("Konto") { Text(session.userName).font(.data) }
                    LabeledContent("Rolle") { Text(session.isAdmin ? "Administrator" : "Auditor").font(.data) }
                    LabeledContent("Gültig bis") {
                        Text(session.expiresOn, format: .dateTime.day().month().hour().minute()).font(.data)
                    }
                }
                Section {
                    Button("Abmelden", role: .destructive) { confirmSignOut = true }
                        .accessibilityIdentifier("settings.signout")
                } footer: {
                    Text("Zum Wechsel zwischen Lab und Produktion abmelden und mit der anderen Server-URL anmelden.")
                }
            }
            Section("App") {
                LabeledContent("Version") {
                    Text(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "–").font(.data)
                }
            }
        }
        .navigationTitle("Einstellungen")
        .confirmationDialog("Wirklich abmelden?", isPresented: $confirmSignOut, titleVisibility: .visible) {
            Button("Abmelden", role: .destructive) { Task { await model.signOut() } }
        }
    }
}
