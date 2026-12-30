// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "RenewPhone",
  platforms: [.macOS(.v13), .iOS(.v16)],
  targets: [
    .target(
      name: "GuardC", path: "Native",
      linkerSettings: [.linkedLibrary("crypto"), .linkedLibrary("ssl")]),
    .target(name: "PhoneCore", dependencies: ["GuardC"], path: "Core"),
    .testTarget(name: "PhoneTests", dependencies: ["PhoneCore", "GuardC"], path: "Tests"),
  ])
