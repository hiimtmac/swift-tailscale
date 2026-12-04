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
	name: "TailscaleURLSessionExample",
	platforms: [.macOS(.v27), .iOS(.v27), .tvOS(.v27), .watchOS(.v27), .visionOS(.v27)],
	products: [.executable(name: "fetch", targets: ["Fetch"])],
	dependencies: [
		.package(url: "https://github.com/apple/swift-argument-parser.git", exact: "1.8.2"),
		.package(name: "swift-tailscale", path: "../../.."),
	],
	targets: [
		.testTarget(
			name: "FetchCommandTests",
			dependencies: [
				"Fetch",
				.product(name: "ArgumentParser", package: "swift-argument-parser"),
				.product(name: "PlatformFoundation", package: "swift-tailscale"),
			],
			swiftSettings: settings
		),
		.executableTarget(
			name: "Fetch",
			dependencies: [
				.product(name: "ArgumentParser", package: "swift-argument-parser"),
				.product(name: "TailscaleProxy", package: "swift-tailscale"),
				.product(name: "TailscaleURLSession", package: "swift-tailscale"),
				.product(name: "PlatformFoundation", package: "swift-tailscale"),
				.product(name: "Tailscale", package: "swift-tailscale"),
			],
			swiftSettings: settings
		),
		.testTarget(
			name: "TailscaleURLSessionTests",
			dependencies: [.product(name: "TailscaleURLSession", package: "swift-tailscale")],
			swiftSettings: settings
		),
	],
	swiftLanguageModes: [.v6]
)
