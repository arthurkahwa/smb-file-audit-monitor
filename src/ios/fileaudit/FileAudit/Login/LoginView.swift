import FileAuditCore
import SwiftUI

/// Anmeldung: Server-URL, Benutzername (UPN oder DOMÄNE\Name) und Kennwort; die Web-App prüft per LDAPS.
struct LoginView: View {
    @Environment(AppModel.self) private var model

    @State private var serverURL = Preferences.serverURL
    @State private var userName = Preferences.lastUserName
    @State private var password = ""
    @State private var remember = Preferences.rememberUserName
    @State private var isWorking = false
    @State private var errorText: String?
    @FocusState private var focus: Field?

    private enum Field { case server, user, password }

    private var serverLocked: Bool { Preferences.managedServerURL != nil }
    private var canSubmit: Bool {
        !isWorking && !serverURL.trimmingCharacters(in: .whitespaces).isEmpty
            && !userName.trimmingCharacters(in: .whitespaces).isEmpty && !password.isEmpty
    }

    var body: some View {
        ZStack {
            Palette.bg.color.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    header
                    form
                    if let errorText {
                        Label(errorText, systemImage: "exclamationmark.triangle.fill")
                            .font(.callout)
                            .foregroundStyle(Palette.err.color)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Palette.errBg.color, in: RoundedRectangle(cornerRadius: 8))
                            .accessibilityIdentifier("login.error")
                    }
                    Button(action: submit) {
                        HStack {
                            if isWorking { ProgressView().tint(Palette.accentInk.color) }
                            Text("Anmelden").fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity, minHeight: 44)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Palette.accent.color)
                    .foregroundStyle(Palette.accentInk.color)
                    .disabled(!canSubmit)
                    .accessibilityIdentifier("login.submit")
                }
                .padding(32)
                .frame(maxWidth: 520)
                .background(Palette.surface.color, in: RoundedRectangle(cornerRadius: 16))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(Palette.border.color))
                .padding(24)
                .frame(maxWidth: .infinity)
                .padding(.top, 60)
            }
        }
        .onAppear { focus = serverURL.isEmpty ? .server : (userName.isEmpty ? .user : .password) }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Image(systemName: "checkmark.shield")
                .font(.system(size: 34))
                .foregroundStyle(Palette.accent.color)
            Text("FileAudit")
                .font(.system(size: 30, weight: .bold))
                .foregroundStyle(Palette.text.color)
            Text("Dateizugriffe auf den Freigaben – manipulationssicher protokolliert.")
                .font(.callout)
                .foregroundStyle(Palette.muted.color)
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 14) {
            field("Server-URL") {
                TextField("https://fileaudit.firma.local", text: $serverURL)
                    .textContentType(.URL)
                    .keyboardType(.URL)
                    .focused($focus, equals: .server)
                    .submitLabel(.next)
                    .onSubmit { focus = .user }
                    .disabled(serverLocked)
                    .accessibilityIdentifier("login.server")
            }
            if serverLocked {
                Text("Vom Gerätemanagement vorgegeben.").font(.caption).foregroundStyle(Palette.faint.color)
            }
            field("Benutzername") {
                TextField("Kontoname ohne Domäne, z. B. anna.muster", text: $userName)
                    .textContentType(.username)
                    .focused($focus, equals: .user)
                    .submitLabel(.next)
                    .onSubmit { focus = .password }
                    .accessibilityIdentifier("login.user")
            }
            field("Kennwort") {
                SecureField("Kennwort", text: $password)
                    .textContentType(.password)
                    .focused($focus, equals: .password)
                    .submitLabel(.go)
                    .onSubmit { if canSubmit { submit() } }
                    .accessibilityIdentifier("login.password")
            }
            Toggle("Benutzernamen merken", isOn: $remember)
                .foregroundStyle(Palette.text.color)
        }
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
    }

    private func field(_ label: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            MicroLabel(label)
            content()
                .font(.data)
                .padding(10)
                .background(Palette.surface2.color, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Palette.border.color))
        }
    }

    private func submit() {
        guard canSubmit else { return }
        isWorking = true
        errorText = nil
        let server = serverURL
        let user = userName.trimmingCharacters(in: .whitespaces)
        let secret = password
        Task {
            defer { isWorking = false }
            do {
                try await model.auth.login(server: server, username: user, password: secret)
                if let address = model.session?.address, Preferences.managedServerURL == nil {
                    Preferences.serverURL = address.displayString
                }
                Preferences.rememberUserName = remember
                Preferences.lastUserName = user
                password = ""
            } catch {
                errorText = error.localizedDescription
                password = ""
                focus = .password
            }
        }
    }
}
