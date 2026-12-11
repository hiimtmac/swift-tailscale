// swift-tools-version: 6.4
import PackageDescription
let settings: [SwiftSetting] = [
	.strictMemorySafety(), .enableExperimentalFeature("Lifetimes"), .enableUpcomingFeature("ExistentialAny"),
	.enableUpcomingFeature("InternalImportsByDefault"), .enableUpcomingFeature("MemberImportVisibility"),
	.enableUpcomingFeature("ImmutableWeakCaptures"), .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
	.enableUpcomingFeature("InferIsolatedConformances"),
]
let package = Package(
	name: "FourWaySwift",
	platforms: [.macOS(.v27)],
	// The in-process sampler is opt-in: linking it, even inert, adds about 9 MiB
	// of idle resident memory, which the other drivers do not carry.
	// profile-four-way.py --mode recorder enables it.
	traits: [.trait(name: "ProfileRecorder", description: "Link the swift-profile-recorder sampler")],
	dependencies: [
		.package(name: "swift-tailscale", path: "../../.."), .package(path: "../Support"),
		// macOS local-fixture trust only (Driver.swift); already pinned through swift-tailscale.
		.package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.37.6"),
		// Development-only in-process sampler; serves only when PROFILE_RECORDER_SERVER_URL_PATTERN is set.
		.package(url: "https://github.com/apple/swift-profile-recorder.git", exact: "0.3.24"),
		.package(url: "https://github.com/apple/swift-log.git", from: "1.16.2"),
	],
	targets: [
		.executableTarget(
			name: "FourWaySwift",
			dependencies: [
				.product(name: "Tailscale", package: "swift-tailscale"),
				.product(name: "FourWaySupport", package: "Support"),
				.product(name: "NIOSSL", package: "swift-nio-ssl", condition: .when(platforms: [.macOS])),
				.product(
					name: "ProfileRecorderServer",
					package: "swift-profile-recorder",
					condition: .when(traits: ["ProfileRecorder"])
				),
				.product(name: "Logging", package: "swift-log", condition: .when(traits: ["ProfileRecorder"])),
			],
			swiftSettings: settings
		)
	],
	swiftLanguageModes: [.v6]
)
