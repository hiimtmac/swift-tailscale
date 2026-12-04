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
	targets: [
		.target(name: "FourWaySupport", swiftSettings: settings),
		.testTarget(name: "FourWaySupportTests", dependencies: ["FourWaySupport"], swiftSettings: settings),
	],
	swiftLanguageModes: [.v6]
)
