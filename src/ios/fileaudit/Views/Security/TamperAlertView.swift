import SwiftUI

/// Vollbild-Alarm bei Manipulationserkennung: pulsierend rot mit Details.
struct TamperAlertView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var pulsate: CGFloat = 1.0

    var body: some View {
        ZStack {
            // Vollbild roter Hintergrund.
            Color(red: 0.38, green: 0.04, blue: 0.04) // --err-bg
                .ignoresSafeArea()

            VStack(spacing: 24) {
                // Warnsymbol mit Pulsieren.
                warningIcon

                // Warnungstext.
                VStack(spacing: 8) {
                    Text("MANIPULATION ERKANNT")
                        .font(.system(size: 22, weight: .bold, design: .monospaced))
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)

                    Text("Die Integritätsprüfung des Audit-Ledgers ist fehlgeschlagen.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                // Details-Box.
                VStack(alignment: .leading, spacing: 10) {
                    Text("Details:")
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.secondary)

                    Text("""
                    Der Hash-Chain-Verlauf des Ledger wurde verändert oder
                    ist nicht mehr vollständig. Dies kann auf unbefugte
                    Änderungen an den Audit-Logs hinweisen.

                    Bitte informieren Sie sofort den Systemadministrator.
                    """)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(12)
                    .background(Color(red: 0.16, green: 0.08, blue: 0.09))
                    .cornerRadius(8)
                }

                Spacer()

                // Zurück-Button.
                Button(action: { dismiss() }) {
                    HStack {
                        Image(systemName: "xmark.circle.fill")
                        Text("Schließen")
                    }
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(Color.red)
                    .cornerRadius(12)
                }
            }
            .padding(32)
        }
        .statusBar(hidden: true)
        .ignoresSafeArea(edges: .all)
        .onAppear {
            // Pulsieren starten.
            withAnimation(Animation.easeInOut(duration: 1.2).repeatForever(autoreverses: true)) {
                pulsate = 1.3
            }
        }
    }

    private var warningIcon: some View {
        VStack(spacing: 8) {
            Circle()
                .fill(Color.red.opacity(0.2))
                .frame(width: 100 * pulsate, height: 100 * pulsate)
                .overlay {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 48))
                        .foregroundStyle(.red)
                }

            Text("KRITISCH")
                .font(.system(size: 14, weight: .bold, design: .monospaced))
                .foregroundStyle(.red)
                .animation(Animation.easeInOut(duration: 1.2).repeatForever(autoreverses: true), value: pulsate)
        }
    }
}

#Preview {
    TamperAlertView()
}
