// swift-tools-version: 5.10
// ShieldCore holds everything in Farfield Shield that can be tested without
// a signed system extension: the §10.2 protocol, service identity, zones and
// rules. The bridge (LaunchAgent) is a plain executable on top of it. The
// app and the extension are built by project.yml (xcodegen), because system
// extensions need an Xcode app bundle.
import PackageDescription

let package = Package(
    name: "FarfieldShield",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "ShieldCore", targets: ["ShieldCore"]),
        .executable(name: "farfield-shield-bridge", targets: ["farfield-shield-bridge"]),
    ],
    targets: [
        .target(name: "ShieldCore"),
        .executableTarget(name: "farfield-shield-bridge", dependencies: ["ShieldCore"], linkerSettings: [.linkedLibrary("bsm")]),
        .testTarget(name: "ShieldCoreTests", dependencies: ["ShieldCore"], exclude: ["Golden"]),
    ]
)
