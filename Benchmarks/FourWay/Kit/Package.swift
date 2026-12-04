// swift-tools-version: 6.4
import PackageDescription
let settings: [SwiftSetting] = [
	.strictMemorySafety(), .enableExperimentalFeature("Lifetimes"), .enableUpcomingFeature("ExistentialAny"),
	.enableUpcomingFeature("InternalImportsByDefault"), .enableUpcomingFeature("MemberImportVisibility"),
	.enableUpcomingFeature("ImmutableWeakCaptures"), .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
	.enableUpcomingFeature("InferIsolatedConformances"),
]
let package = Package(
	name: "FourWayKit",
	platforms: [.macOS(.v27)],
	dependencies: [.package(path: "../../../.build/four-way-libtailscale/swift"), .package(path: "../Support")],
	targets: [
		.executableTarget(
			name: "FourWayKit",
			dependencies: [
				.product(name: "TailscaleKit", package: "swift"), .product(name: "FourWaySupport", package: "Support"),
			],
			swiftSettings: settings
		)
	],
	swiftLanguageModes: [.v6]
)
