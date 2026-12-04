// swift-tools-version: 6.4
import CompilerPluginSupport
import PackageDescription

// The external product's macro target isn't exported as a testable product.
// Compile its unchanged source with the settings from its reviewed manifest.
// This package never supplies a runtime or plugin to application builds.
let upstreamMacroSettings: [SwiftSetting] = [
	.enableExperimentalFeature("StrictConcurrency"),
	.enableExperimentalFeature("ImportMacroAliases"),
	.enableUpcomingFeature("InferSendableFromCaptures"),
	.enableUpcomingFeature("MemberImportVisibility"),
	.swiftLanguageMode(.v5),
]
let package = Package(
	name: "NewCodableMacroValidation",
	platforms: [.macOS(.v27), .iOS(.v27), .tvOS(.v27), .watchOS(.v27), .visionOS(.v27)],
	dependencies: [
		.package(
			url: "https://github.com/swiftlang/swift-syntax.git",
			exact: "__SYNTAX_VERSION__"
		)
	],
	targets: [
		.macro(
			name: "NewCodableMacros",
			dependencies: [
				.product(name: "SwiftSyntax", package: "swift-syntax"),
				.product(name: "SwiftSyntaxMacros", package: "swift-syntax"),
				.product(name: "SwiftSyntaxBuilder", package: "swift-syntax"),
				.product(name: "SwiftDiagnostics", package: "swift-syntax"),
				.product(name: "SwiftCompilerPlugin", package: "swift-syntax"),
			],
			swiftSettings: upstreamMacroSettings
		),
		.testTarget(
			name: "NewCodableMacrosTests",
			dependencies: [
				"NewCodableMacros",
				.product(name: "SwiftSyntaxMacrosTestSupport", package: "swift-syntax"),
			],
			swiftSettings: upstreamMacroSettings
		),
	],
	swiftLanguageModes: [.v6]
)
