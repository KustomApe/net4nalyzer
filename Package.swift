// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Net4nalyzer",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "Net4nalyzer",
            path: "Sources/Net4nalyzer",
            swiftSettings: [.swiftLanguageMode(.v5)],
            linkerSettings: [.linkedFramework("CoreWLAN"), .linkedFramework("SystemConfiguration")]
        )
    ]
)
