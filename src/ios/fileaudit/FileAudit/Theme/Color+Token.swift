import FileAuditCore
import SwiftUI
import UIKit

extension ColorToken {
    /// SwiftUI-Farbe, die dem System-Erscheinungsbild folgt (dunkel ist der Normalfall im Betrieb).
    var color: Color {
        let dark = dark
        let light = light
        return Color(uiColor: UIColor { traits in
            UIColor(rgb: traits.userInterfaceStyle == .light ? light : dark)
        })
    }
}

private extension UIColor {
    convenience init(rgb: UInt32) {
        self.init(
            red: CGFloat((rgb >> 16) & 0xFF) / 255,
            green: CGFloat((rgb >> 8) & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: 1
        )
    }
}
