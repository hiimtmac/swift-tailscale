// swift-tools-version: 6.4

import PackageDescription

let settings: [SwiftSetting] = [
	.strictMemorySafety(),
	.enableExperimentalFeature("Lifetimes"),
	.enableUpcomingFeature("ExistentialAny"),
	.enableUpcomingFeature("InternalImportsByDefault"),
	.enableUpcomingFeature("MemberImportVisibility"),
	.enableUpcomingFeature("ImmutableWeakCaptures"),
	.enableUpcomingFeature("NonisolatedNonsendingByDefault"),
	.enableUpcomingFeature("InferIsolatedConformances"),
]

// Runs the core TailscaleProxy tests against the library products as an external
// consumer; scripts/test-tsan.py verifies its instrumentation (proxy-consumer).
let package = Package(
	name: "TailscaleProxyConsumer",
	platforms: [.macOS(.v27), .iOS(.v27), .tvOS(.v27), .watchOS(.v27), .visionOS(.v27)],
	dependencies: [
		.package(name: "swift-tailscale", path: "../.."),
		.package(url: "https://github.com/apple/swift-nio.git", exact: "2.106.0"),
	],
	targets: [
		.testTarget(
			name: "TailscaleProxyTests",
			dependencies: [
				.product(name: "TailscaleProxy", package: "swift-tailscale"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
			],
			swiftSettings: settings
		)
	],
	swiftLanguageModes: [.v6]
)
