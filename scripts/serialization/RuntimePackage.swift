// swift-tools-version: 6.4
import PackageDescription

// Project regression scaffolding only. The runtime and its compiler plugin are
// the normal remote product; dependency-owned suites are not validation targets.
let package = Package(
	name: "SerializationRuntimeValidation",
	platforms: [.macOS(.v26), .iOS(.v26), .tvOS(.v26), .watchOS(.v26), .visionOS(.v26)],
	dependencies: [
		.package(url: "__PROVIDER_URL__", exact: "__PROVIDER_VERSION__"),
		.package(url: "https://github.com/apple/swift-collections.git", exact: "__COLLECTIONS_VERSION__"),
	],
	targets: [
		.testTarget(
			name: "SerializationRegressionTests",
			dependencies: [
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
			],
			path: "RegressionTests",
			swiftSettings: [
				.strictMemorySafety(),
				.enableExperimentalFeature("Lifetimes"),
				.enableUpcomingFeature("ExistentialAny"),
				.enableUpcomingFeature("InternalImportsByDefault"),
				.enableUpcomingFeature("MemberImportVisibility"),
				.enableUpcomingFeature("ImmutableWeakCaptures"),
				.enableUpcomingFeature("NonisolatedNonsendingByDefault"),
				.enableUpcomingFeature("InferIsolatedConformances"),
			]
		),
		.executableTarget(
			name: "SerializationOverflowProbe",
			dependencies: [
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
			],
			path: "OverflowProbe",
			swiftSettings: [
				.strictMemorySafety(),
				.enableExperimentalFeature("Lifetimes"),
				.enableUpcomingFeature("ExistentialAny"),
				.enableUpcomingFeature("InternalImportsByDefault"),
				.enableUpcomingFeature("MemberImportVisibility"),
				.enableUpcomingFeature("ImmutableWeakCaptures"),
				.enableUpcomingFeature("NonisolatedNonsendingByDefault"),
				.enableUpcomingFeature("InferIsolatedConformances"),
			]
		),
	],
	swiftLanguageModes: [.v6]
)
