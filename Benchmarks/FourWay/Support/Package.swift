// swift-tools-version: 6.4
import PackageDescription
let settings: [SwiftSetting] = [
	.strictMemorySafety(), .enableExperimentalFeature("Lifetimes"), .enableUpcomingFeature("ExistentialAny"),
	.enableUpcomingFeature("InternalImportsByDefault"), .enableUpcomingFeature("MemberImportVisibility"),
	.enableUpcomingFeature("ImmutableWeakCaptures"), .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
	.enableUpcomingFeature("InferIsolatedConformances"),
]
let package = Package(
	name: "FourWaySupport",
	platforms: [.macOS(.v27)],
	products: [.library(name: "FourWaySupport", targets: ["FourWaySupport"])],
	// swift-system writes published records without Foundation's per-write fsync (see DriverConfiguration.write).
	dependencies: [.package(url: "https://github.com/apple/swift-system.git", from: "1.9.0")],
	targets: [
		.target(
			name: "FourWaySupport",
			dependencies: [.product(name: "SystemPackage", package: "swift-system")],
			swiftSettings: settings
		),
		.testTarget(name: "FourWaySupportTests", dependencies: ["FourWaySupport"], swiftSettings: settings),
	],
	swiftLanguageModes: [.v6]
)
