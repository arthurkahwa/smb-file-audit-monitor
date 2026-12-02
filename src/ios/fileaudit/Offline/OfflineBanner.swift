import SwiftUI

/// Gelber Banner: "Keine Verbindung — Anzeige veralteter Daten"
struct OfflineBanner: View {
    let isOffline: Bool

    var body: some View {
        Group {
            if isOffline {
                HStack(spacing: 8) {
                    Image(systemName: "wifi.slash")
                        .foregroundStyle(Color(red: 0.78, green: 0.53, blue: 0.05)) // Amber

                    Text("Keine Verbindung — Anzeige veralteter Daten")
                        .font(.caption2)
                        .fontWeight(.semibold)

                    Spacer()
                }
                .padding(6)
                .background(Color(red: 0.78, green: 0.53, blue: 0.05).opacity(0.15)) // Amber background
                .frame(maxWidth: .infinity)
            }
        }
    }
}

#Preview {
    VStack(spacing: 0) {
        OfflineBanner(isOffline: true)
            .background(Color(red: 0.04, green: 0.06, blue: 0.08))

        Text("Inhalt ...")
            .foregroundStyle(.secondary)
    }
}
