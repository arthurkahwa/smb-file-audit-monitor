/// Farbwert als Paar aus dunkler und heller Variante (RGB-Hex), Quelle: Spec Component 4b.
/// Die Umrechnung in SwiftUI-Farben erfolgt in der App, damit dieser Kern plattformneutral bleibt.
public struct ColorToken: Equatable, Hashable, Sendable {
    /// RGB-Wert im dunklen Erscheinungsbild (Standard für den Betrieb).
    public let dark: UInt32
    /// RGB-Wert im hellen Erscheinungsbild.
    public let light: UInt32

    public init(dark: UInt32, light: UInt32) {
        self.dark = dark
        self.light = light
    }
}

/// Design-Tokens der Web-Konsole (dunkel/hell), unverändert übernommen.
public enum Palette {
    public static let bg = ColorToken(dark: 0x0A0F14, light: 0xEEF2F4)
    public static let surface = ColorToken(dark: 0x0F1820, light: 0xFFFFFF)
    public static let surface2 = ColorToken(dark: 0x14202A, light: 0xF4F8F9)
    public static let elev = ColorToken(dark: 0x172734, light: 0xFFFFFF)
    public static let border = ColorToken(dark: 0x21323D, light: 0xD6DEE3)
    public static let borderSoft = ColorToken(dark: 0x1A2832, light: 0xE7EEF1)
    public static let text = ColorToken(dark: 0xE2ECF2, light: 0x16222B)
    public static let muted = ColorToken(dark: 0x8198A6, light: 0x566671)
    public static let faint = ColorToken(dark: 0x5D7180, light: 0x8696A0)
    public static let accent = ColorToken(dark: 0x2DD4BF, light: 0x0F766E)
    public static let accentInk = ColorToken(dark: 0x06231F, light: 0xFFFFFF)
    public static let accentSoft = ColorToken(dark: 0x123734, light: 0xDCEFEC)
    public static let err = ColorToken(dark: 0xF87171, light: 0xD11A2A)
    public static let warn = ColorToken(dark: 0xF5B94A, light: 0xA8650A)
    public static let info = ColorToken(dark: 0x4CB7E8, light: 0x0B6EA8)
    public static let debug = ColorToken(dark: 0x8092A0, light: 0x5A6B75)
    public static let errBg = ColorToken(dark: 0x2A1417, light: 0xFBEAEC)
    public static let warnBg = ColorToken(dark: 0x2A2010, light: 0xF8EFDD)
    public static let infoBg = ColorToken(dark: 0x0E2533, light: 0xE3F0F8)
    public static let debugBg = ColorToken(dark: 0x1A2530, light: 0xEEF2F4)
}

/// Vorder- und Hintergrund eines Abzeichens (Badge).
public struct BadgeStyle: Equatable, Sendable {
    public let foreground: ColorToken
    public let background: ColorToken

    public init(foreground: ColorToken, background: ColorToken) {
        self.foreground = foreground
        self.background = background
    }
}

/// Feste Farbsemantik für Aktionen und Risiko – geteilt mit der Web-Konsole (nicht abweichen).
public enum Semantics {
    /// Aktionsfarbe: Create → Akzent, Update → Sky, Delete → Rot, Rename → Amber; sonst neutral.
    public static func action(_ action: String) -> BadgeStyle {
        switch action {
        case "Create": BadgeStyle(foreground: Palette.accent, background: Palette.accentSoft)
        case "Update": BadgeStyle(foreground: Palette.info, background: Palette.infoBg)
        case "Delete": BadgeStyle(foreground: Palette.err, background: Palette.errBg)
        case "Rename": BadgeStyle(foreground: Palette.warn, background: Palette.warnBg)
        default: BadgeStyle(foreground: Palette.muted, background: Palette.surface2)
        }
    }

    /// Risiko-Abzeichen: Low → Slate, Medium → Amber, High/Critical → Rot; ohne Bewertung kein Abzeichen.
    public static func risk(_ level: String?) -> BadgeStyle? {
        switch level {
        case "Low": BadgeStyle(foreground: Palette.debug, background: Palette.debugBg)
        case "Medium": BadgeStyle(foreground: Palette.warn, background: Palette.warnBg)
        case "High", "Critical": BadgeStyle(foreground: Palette.err, background: Palette.errBg)
        default: nil
        }
    }

    /// Farbe des linken Zeilenrands (kodiert das Risiko); ohne Bewertung transparent.
    public static func riskEdge(_ level: String?) -> ColorToken? {
        risk(level)?.foreground
    }

    /// Nur „Critical“ pulsiert.
    public static func riskPulses(_ level: String?) -> Bool {
        level == "Critical"
    }
}
