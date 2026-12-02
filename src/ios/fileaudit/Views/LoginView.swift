import SwiftUI

/// Anmeldeansicht: Ruft KerberosFirstAuth auf, um ein Ticket zu beschaffen, und übergibt
/// die Daten dann an JwtAuthProvider für den JWT-Flow.
struct LoginView: View {
    @State private var username = ""
    @State private var password = ""
    @State private var realm = "LAB.LOCAL"
    @State private var kdcHost = ""
    @State private var state: LoginState = .idle
    @State private var isLoading = false

    let onSubmit: (String, String, String, String) async throws -> Void

    enum LoginState {
        case idle
        case working
        case failed(String)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Active Directory") {
                    TextField("Benutzername", text: $username)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    SecureField("Passwort", text: $password)
                        .textContentType(.password)
                }

                Section("Domäne") {
                    TextField("Realm", text: $realm)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    TextField("KDC-Host (optional)", text: $kdcHost)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .foregroundColor(.secondary)
                } footer: {
                    Text("Leer = DNS-SRV-Entdeckung (_kerberos._tcp.\(realm)). Für *.local-Domänen die IP des Domänencontrollers angeben.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                Section {
                    Button(action: performLogin) {
                        HStack {
                            Text("Anmelden")
                            Spacer()
                            if isLoading { ProgressView() }
                        }
                    }
                    .disabled(!canSubmit || isLoading)
                } footer: {
                    if case .failed(let msg) = state {
                        Label(msg, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Anmelden")
            .animation(.default, value: state)
        }
        .onAppear {
            state = .idle
        }
    }

    private var canSubmit: Bool {
        !username.trimmingCharacters(in: .whitespaces).isEmpty &&
        !password.isEmpty &&
        !realm.trimmingCharacters(in: .whitespaces).isEmpty
    }

    private func performLogin() {
        Task {
            isLoading = true
            state = .working
            do {
                try await onSubmit(username, password, realm, kdcHost)
                state = .idle
            } catch {
                state = .failed(error.localizedDescription)
            }
            isLoading = false
        }
    }
}

#Preview {
    LoginView(onSubmit: { _, _, _, _ in })
}
