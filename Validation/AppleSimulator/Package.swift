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

let package = Package(
	name: "AppleSimulatorValidation",
	platforms: [.macOS(.v27), .iOS(.v27)],
	products: [.library(name: "SimulatorProbe", targets: ["SimulatorProbe"])],
	dependencies: [
		.package(url: "https://github.com/apple/swift-nio.git", exact: "2.106.1"),
		.package(name: "swift-tailscale", path: "../.."),
	],
	targets: [
		.target(
			name: "SimulatorProbe",
			dependencies: [
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "Tailcat", package: "swift-tailscale"),
				.product(name: "Tailscale", package: "swift-tailscale"),
				.product(name: "TailscaleProxy", package: "swift-tailscale"),
				.product(name: "TailscaleURLSession", package: "swift-tailscale"),
			],
			swiftSettings: settings
		)
	],
	swiftLanguageModes: [.v6]
)
