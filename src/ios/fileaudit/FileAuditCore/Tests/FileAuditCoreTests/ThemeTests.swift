import Testing
@testable import FileAuditCore

/// Farbsemantik laut Spec Component 4b – identisch zur Web-Konsole.
struct ThemeTests {
    @Test func tokensEntsprechenDerWebTabelle() {
        #expect(Palette.accent == ColorToken(dark: 0x2DD4BF, light: 0x0F766E))
        #expect(Palette.err == ColorToken(dark: 0xF87171, light: 0xD11A2A))
        #expect(Palette.warn == ColorToken(dark: 0xF5B94A, light: 0xA8650A))
        #expect(Palette.info == ColorToken(dark: 0x4CB7E8, light: 0x0B6EA8))
        #expect(Palette.debug == ColorToken(dark: 0x8092A0, light: 0x5A6B75))
        #expect(Palette.bg == ColorToken(dark: 0x0A0F14, light: 0xEEF2F4))
    }

    @Test(arguments: [
        ("Create", Palette.accent, Palette.accentSoft),
        ("Update", Palette.info, Palette.infoBg),
        ("Delete", Palette.err, Palette.errBg),
        ("Rename", Palette.warn, Palette.warnBg),
    ])
    func aktionsfarben(action: String, foreground: ColorToken, background: ColorToken) {
        let style = Semantics.action(action)
        #expect(style.foreground == foreground)
        #expect(style.background == background)
    }

    @Test func unbekannteAktionIstNeutral() {
        #expect(Semantics.action("PermissionChange") == BadgeStyle(foreground: Palette.muted, background: Palette.surface2))
    }

    @Test(arguments: [
        ("Low", Palette.debug, false),
        ("Medium", Palette.warn, false),
        ("High", Palette.err, false),
        ("Critical", Palette.err, true),
    ])
    func risikofarben(level: String, edge: ColorToken, pulses: Bool) {
        #expect(Semantics.riskEdge(level) == edge)
        #expect(Semantics.risk(level)?.foreground == edge)
        #expect(Semantics.riskPulses(level) == pulses)
    }

    @Test func ohneRisikoKeinRand() {
        #expect(Semantics.riskEdge(nil) == nil)
        #expect(Semantics.risk(nil) == nil)
    }
}
