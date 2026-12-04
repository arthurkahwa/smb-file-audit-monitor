// swift-tools-version: 6.2
// Plattformneutraler Kern der iPad-App (Modelle, Netzwerk, Anmeldung, SignalR, Farbsemantik).
// Läuft auch auf macOS, damit `swift test` ohne iOS-Simulator möglich ist.
import PackageDescription

let package = Package(
    name: "FileAuditCore",
    defaultLocalization: "de",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "FileAuditCore", targets: ["FileAuditCore"]),
    ],
    targets: [
        .target(
            name: "FileAuditCore",
            swiftSettings: [.treatAllWarnings(as: .error)]
        ),
        .testTarget(
            name: "FileAuditCoreTests",
            dependencies: ["FileAuditCore"]
        ),
    ],
    swiftLanguageModes: [.v6]
)
