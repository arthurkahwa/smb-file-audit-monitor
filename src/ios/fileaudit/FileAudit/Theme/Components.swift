import FileAuditCore
import SwiftUI

/// Schriften laut Spec 4b: Chrome in der Systemschrift, alle Daten in Monospace mit Tabellenziffern.
extension Font {
    static let data = Font.system(.callout, design: .monospaced)
    static let dataSmall = Font.system(.caption, design: .monospaced)
    static let microLabel = Font.system(size: 10.5, weight: .medium, design: .monospaced)
}

/// Abzeichen (Pille mit Statuspunkt); „Critical“ pulsiert.
struct BadgeView: View {
    let text: String
    let style: BadgeStyle
    var pulses = false

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 5) {
            Circle()
                .fill(style.foreground.color)
                .frame(width: 6, height: 6)
                .symbolEffectPulse(active: pulses && !reduceMotion)
            Text(text)
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
        }
        .foregroundStyle(style.foreground.color)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(style.background.color, in: Capsule())
        .accessibilityElement(children: .combine)
    }
}

private struct PulseModifier: ViewModifier {
    let active: Bool
    @State private var faded = false

    func body(content: Content) -> some View {
        content
            .opacity(active && faded ? 0.3 : 1)
            .animation(active ? .easeInOut(duration: 0.9).repeatForever(autoreverses: true) : .default, value: faded)
            .onAppear { faded = active }
            .onChange(of: active) { _, newValue in faded = newValue }
    }
}

extension View {
    func symbolEffectPulse(active: Bool) -> some View {
        modifier(PulseModifier(active: active))
    }

    /// Panel-Optik der Konsole (Fläche 2, 1-px-Rahmen).
    func panel() -> some View {
        padding(14)
            .background(Palette.surface2.color, in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Palette.border.color, lineWidth: 1))
    }
}

/// Aktions-Abzeichen mit deutscher Beschriftung.
struct ActionBadge: View {
    let action: String

    var body: some View {
        BadgeView(text: Labels.action(action), style: Semantics.action(action))
    }
}

/// Risiko-Abzeichen; ohne ML-Bewertung ein Strich.
struct RiskBadge: View {
    let level: String?

    var body: some View {
        if let style = Semantics.risk(level), let level {
            BadgeView(text: Labels.risk(level), style: style, pulses: Semantics.riskPulses(level))
        } else {
            Text("–").font(.dataSmall).foregroundStyle(Palette.faint.color)
        }
    }
}

/// Mono-Mikrobeschriftung (Großbuchstaben, gesperrt).
struct MicroLabel: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text.uppercased())
            .font(.microLabel)
            .tracking(1.2)
            .foregroundStyle(Palette.muted.color)
    }
}

/// Deutsche Anzeigetexte für Werte aus der API (die API-Werte selbst bleiben unverändert).
enum Labels {
    static func action(_ action: String) -> String {
        switch action {
        case "Create": "Erstellt"
        case "Update": "Geändert"
        case "Delete": "Gelöscht"
        case "Rename": "Umbenannt"
        case "Move": "Verschoben"
        case "PermissionChange": "Rechte"
        default: action
        }
    }

    static func risk(_ level: String) -> String {
        switch level {
        case "Low": "Niedrig"
        case "Medium": "Mittel"
        case "High": "Hoch"
        case "Critical": "Kritisch"
        default: level
        }
    }

    static func attribution(_ state: String) -> String {
        switch state {
        case "Matched": "Zugeordnet"
        case "Inferred": "Abgeleitet"
        case "NoSubject": "Ohne Benutzer"
        case "NoFsEvent": "Ohne Dateiereignis"
        case "Ambiguous": "Mehrdeutig"
        case "Reconciled": "Abgeglichen"
        default: state
        }
    }
}
