// swift-tools-version: 6.4
import PackageDescription

// Project regression scaffolding only. The runtime and its compiler plugin are
// the normal remote product; dependency-owned suites are not validation targets.
let package = Package(
	name: "NewCodableRuntimeValidation",
	platforms: [.macOS(.v27), .iOS(.v27), .tvOS(.v27), .watchOS(.v27), .visionOS(.v27)],
	dependencies: [
		.package(url: "__PROVIDER_URL__", exact: "__PROVIDER_VERSION__"),
		.package(url: "https://github.com/apple/swift-collections.git", exact: "__COLLECTIONS_VERSION__"),
	],
	targets: [
		.testTarget(
			name: "NewCodableRegressionTests",
			dependencies: [.product(name: "NewCodable", package: "swift-new-codable")],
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
			name: "NewCodableOverflowProbe",
			dependencies: [.product(name: "NewCodable", package: "swift-new-codable")],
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
