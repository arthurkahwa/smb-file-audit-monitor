import FileAuditCore
import SwiftUI

/// Einstiegspunkt der iPad-App.
@main
struct FileAuditApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            Group {
                if model.session != nil {
                    RootView()
                } else {
                    LoginView()
                }
            }
            .environment(model)
            .tint(Palette.accent.color)
            .onChange(of: model.session?.address, initial: true) { model.sessionChanged() }
        }
    }
}
