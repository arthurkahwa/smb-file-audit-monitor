import SwiftUI

struct LoginView: View {
    @State private var model = LoginViewModel()
    @FocusState private var focus: Field?

    private enum Field { case user, domain, password, kdc }

    var body: some View {
        NavigationStack {
            Form {
                if case .signedIn(let ticket) = model.state {
                    signedInSections(ticket)
                } else {
                    loginSections
                }
            }
            .navigationTitle("Kerberos SSO")
            .animation(.default, value: model.state)
            .task { await model.restore() }
        }
    }

    // MARK: Login

    @ViewBuilder
    private var loginSections: some View {
        Section("Active Directory") {
            TextField("Username", text: $model.username)
                .textContentType(.username)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($focus, equals: .user)
                .accessibilityIdentifier("username")
                .submitLabel(.next)
                .onSubmit { focus = .domain }

            TextField("Domain", text: $model.domain)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .focused($focus, equals: .domain)
                .accessibilityIdentifier("domain")
                .submitLabel(.next)
                .onSubmit { focus = .password }

            SecureField("Password", text: $model.password)
                .textContentType(.password)
                .focused($focus, equals: .password)
                .accessibilityIdentifier("password")
                .submitLabel(.go)
                .onSubmit(submit)
        }

        Section {
            TextField("KDC host (optional)", text: $model.kdcHost)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .focused($focus, equals: .kdc)
                .accessibilityIdentifier("kdcHost")
        } footer: {
            Text("Empty = discover via DNS SRV (_kerberos._tcp.\(model.domain.uppercased())). For *.local domains use the DC's IP.")
        }

        Section {
            Button(action: submit) {
                HStack {
                    Text("Sign In")
                    Spacer()
                    if model.isWorking { ProgressView() }
                }
            }
            .disabled(!model.canSubmit)
            .accessibilityIdentifier("signIn")
        } footer: {
            if case .failed(let message) = model.state {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .accessibilityIdentifier("loginError")
            }
        }
    }

    // MARK: Signed in

    @ViewBuilder
    private func signedInSections(_ ticket: KerberosTicket) -> some View {
        Section("Ticket-Granting Ticket") {
            LabeledContent("Principal", value: ticket.principal)
                .accessibilityIdentifier("principal")
            LabeledContent("Expires",
                           value: ticket.expiresAt.formatted(date: .abbreviated, time: .shortened))
        }
        Section {
            Button("Sign Out", role: .destructive) {
                Task { await model.signOut() }
            }
            .accessibilityIdentifier("signOut")
        }
    }

    private func submit() {
        focus = nil
        Task { await model.signIn() }
    }
}

#Preview { LoginView() }
