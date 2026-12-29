// swift-tools-version: 6.4
// MARK: - BEGIN exact copy of the root Package.swift (scripts/checks/check-package-copies.py)
// swift-format-ignore-file

import PackageDescription

// Platforms whose Swift runtime ships with the OS. Their package floor is 26, so
// Apple 27 standard-library APIs come from the Compatibility substitutes.
let applePlatforms: [Platform] = [.macOS, .macCatalyst, .iOS, .tvOS, .watchOS, .visionOS]

// APPLE_26_SUBSTITUTES selects Apple 26-compatible spellings where native Swift 6.4
// code needs Apple 27; other platforms compile the native code unchanged.
let languageSettings: [SwiftSetting] = [
	.strictMemorySafety(),
	.enableExperimentalFeature("Lifetimes"),
	.enableUpcomingFeature("ExistentialAny"),
	.enableUpcomingFeature("InternalImportsByDefault"),
	.enableUpcomingFeature("MemberImportVisibility"),
	.enableUpcomingFeature("ImmutableWeakCaptures"),
	.enableUpcomingFeature("NonisolatedNonsendingByDefault"),
	.enableUpcomingFeature("InferIsolatedConformances"),
	.define("APPLE_26_SUBSTITUTES", .when(platforms: applePlatforms)),
]

let package = Package(
	name: "swift-tailscale",
	platforms: [
		.macOS(.v26),
		.iOS(.v26),
		.tvOS(.v26),
		.watchOS(.v26),
		.visionOS(.v26),
	],
	products: [
		.library(name: "Tailscale", targets: ["Tailscale"]),
		.library(name: "TailscaleNIO", targets: ["TailscaleNIO"]),
		.library(name: "TailscaleProxy", targets: ["TailscaleProxy"]),
		.library(name: "TailscaleHTTPS", targets: ["TailscaleHTTPS"]),
		.library(name: "TailscaleURLSession", targets: ["TailscaleURLSession"]),
		.library(name: "Tailcat", targets: ["Tailcat"]),
		// Platform module selection for this package's integrations and their consumers.
		.library(name: "PlatformFoundation", targets: ["PlatformFoundation"]),
		.library(name: "PlatformLibc", targets: ["PlatformLibc"]),
		// Underscored products are internal: browser and test support, not public API.
		.library(name: "_TailscaleBrowserSupport", targets: ["TailscaleBrowserSupport"]),
		.library(name: "_TailcatTestSupport", targets: ["TailcatTestSupport"]),
		.library(name: "_TailscaleTestSupport", targets: ["TailscaleTestSupport"]),
	],
	dependencies: [
		// Command plugin for generating the package's DocC articles; no product links it.
		.package(url: "https://github.com/apple/swift-docc-plugin.git", from: "1.4.3"),
		.package(url: "https://github.com/apple/swift-collections.git", from: "1.7.5"),
		.package(url: "https://github.com/apple/swift-nio.git", from: "2.106.0"),
		.package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.37.6"),
		.package(url: "https://github.com/apple/swift-nio-http2.git", from: "1.44.0"),
		.package(url: "https://github.com/apple/swift-async-algorithms.git", from: "1.1.2"),
		.package(url: "https://github.com/apple/swift-log.git", from: "1.14.0"),
		.package(url: "https://github.com/apple/swift-metrics.git", from: "2.7.0"),
		.package(url: "https://github.com/apple/swift-crypto.git", from: "5.1.2"),
		.package(url: "https://github.com/apple/swift-certificates.git", from: "1.23.1"),
		.package(url: "https://github.com/apple/swift-asn1.git", from: "1.7.3"),
		.package(url: "https://github.com/hiimtmac/swift-serialization.git", .upToNextMinor(from: "0.1.9")),
	],
	targets: [
		.target(
			name: "PlatformFoundation",
			swiftSettings: languageSettings
		),
		.target(
			name: "PlatformLibc",
			swiftSettings: languageSettings
		),
		.target(
			name: "Compatibility",
			dependencies: [
				.product(name: "BasicContainers", package: "swift-collections", condition: .when(platforms: applePlatforms))
			],
			// The Apple MutableRef substitute takes its address as the standard library does.
			swiftSettings: languageSettings + [.enableExperimentalFeature("BuiltinModule")]
		),
		.testTarget(
			name: "CompatibilityTests",
			dependencies: [
				.target(name: "Compatibility")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Bits",
			dependencies: [
				.target(name: "Compatibility")
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "BitsTests",
			dependencies: [
				.target(name: "Bits"),
				.target(name: "Compatibility"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "CBOR",
			swiftSettings: languageSettings
		),
		.target(
			name: "Keys",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "PlatformFoundation"),
				.product(name: "Crypto", package: "swift-crypto")
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "KeysTests",
			dependencies: [
				.target(name: "Keys"),
				.target(name: "PlatformFoundation"),
				.product(name: "Crypto", package: "swift-crypto"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "CryptoPrimitives",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "PlatformFoundation"),
				.product(name: "Crypto", package: "swift-crypto")
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "CryptoPrimitivesTests",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "CryptoPrimitives"),
				.product(name: "Crypto", package: "swift-crypto"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Noise",
			dependencies: [
				.target(name: "CryptoPrimitives"),
				.target(name: "Keys"),
				.target(name: "PlatformFoundation"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "NIOCore", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "NoiseTests",
			dependencies: [
				.target(name: "CryptoPrimitives"),
				.target(name: "Keys"),
				.target(name: "Noise"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "TailnetLock",
			dependencies: [
				.target(name: "CBOR"),
				.target(name: "Control"),
				.target(name: "CryptoPrimitives"),
				.target(name: "Keys"),
				.target(name: "PlatformFoundation"),
				.product(name: "Crypto", package: "swift-crypto"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailnetLockTests",
			dependencies: [
				.target(name: "Control"),
				.target(name: "CryptoPrimitives"),
				.target(name: "Keys"),
				.target(name: "PlatformFoundation"),
				.target(name: "TailnetLock"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Wire",
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "WireTests",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "Wire"),
				.target(name: "WireFuzzSupport"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "JSONSupport",
			dependencies: [
				.target(name: "Compatibility"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization")
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "JSONSupportTests",
			dependencies: [
				.target(name: "JSONSupport"),
				.target(name: "WireFuzzSupport"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "DNS",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "DNSNative",
			dependencies: [
				.target(name: "DNS"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "DNSTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "DNS"),
				.target(name: "DNSNative"),
				.target(name: "TailscaleTestSupport"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.target(name: "Keys"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "RuntimeSupport",
			dependencies: [
				.target(name: "Compatibility")
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "RuntimeSupportTests",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "RuntimeSupport")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Store",
			dependencies: [
				.product(name: "BasicContainers", package: "swift-collections"),
				.product(name: "DequeModule", package: "swift-collections"),
				.product(name: "HashTreeCollections", package: "swift-collections"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "StoreTests",
			dependencies: [
				.target(name: "Store"),
				.product(name: "HashTreeCollections", package: "swift-collections"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "BART",
			dependencies: [
				.target(name: "Bits"),
				.target(name: "Compatibility")
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "BARTTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Bits"),
				.target(name: "Compatibility"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "PacketFilter",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Bits"),
				.target(name: "Compatibility"),
				.product(name: "BitCollections", package: "swift-collections"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "PacketFilterTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Bits"),
				.target(name: "Compatibility"),
				.target(name: "PacketFilter"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Tunnel",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "CryptoPrimitives"),
				.target(name: "Keys"),
				.target(name: "Noise"),
				.target(name: "RuntimeSupport"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TunnelTests",
			dependencies: [
				.target(name: "Bits"),
				.target(name: "Compatibility"),
				.target(name: "CryptoPrimitives"),
				.target(name: "Keys"),
				.target(name: "Noise"),
				.target(name: "RuntimeSupport"),
				.target(name: "Tunnel"),
				.target(name: "TunnelIO"),
				.target(name: "WireFuzzSupport"),
				.product(name: "AsyncAlgorithms", package: "swift-async-algorithms"),
				.product(name: "NIOCore", package: "swift-nio"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "TunnelIO",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "PlatformLibc"),
				.target(name: "RuntimeSupport"),
				.target(name: "Tunnel"),
				.product(name: "AsyncAlgorithms", package: "swift-async-algorithms"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "DERP",
			dependencies: [
				.target(name: "CryptoPrimitives"),
				.target(name: "JSONSupport"),
				.target(name: "Keys"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "DERPNative",
			dependencies: [
				.target(name: "DERP"),
				.target(name: "Keys"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "NIOWebSocket", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "DERPTests",
			dependencies: [
				.target(name: "DERP"),
				.target(name: "DERPNative"),
				.target(name: "Keys"),
				.target(name: "WireFuzzSupport"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Disco",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "CryptoPrimitives"),
				.target(name: "Keys"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "DiscoTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Disco"),
				.target(name: "Keys"),
				.target(name: "WireFuzzSupport"),
				.target(name: "Compatibility"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Control",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "JSONSupport"),
				.target(name: "Keys"),
				.target(name: "Noise"),
				.target(name: "PacketFilter"),
				.target(name: "PlatformFoundation"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "ControlNative",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "JSONSupport"),
				.target(name: "Keys"),
				.target(name: "Noise"),
				.target(name: "PlatformFoundation"),
				.target(name: "PlatformLibc"),
				.product(name: "Logging", package: "swift-log"),
				.product(name: "Metrics", package: "swift-metrics"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "_NIOFileSystem", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOHTTP2", package: "swift-nio-http2"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "ControlTests",
			dependencies: [
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "CryptoPrimitives"),
				.target(name: "JSONSupport"),
				.target(name: "Keys"),
				.target(name: "Noise"),
				.target(name: "PacketFilter"),
				.target(name: "PlatformFoundation"),
				.target(name: "PlatformLibc"),
				.product(name: "InMemoryLogging", package: "swift-log"),
				.product(name: "MetricsTestKit", package: "swift-metrics"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "_NIOFileSystem", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.target(name: "BART"),
				.product(name: "Logging", package: "swift-log"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Transport",
			dependencies: [
				.target(name: "Compatibility"),
				.target(name: "Tunnel"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "TransportNative",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "DERP"),
				.target(name: "DERPNative"),
				.target(name: "PlatformFoundation"),
				.target(name: "PlatformLibc"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "NIOTLS", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TransportTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "DERP"),
				.target(name: "DERPNative"),
				.target(name: "PlatformFoundation"),
				.target(name: "PlatformLibc"),
				.target(name: "Transport"),
				.target(name: "TransportNative"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.target(name: "Compatibility"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Netstack",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Transport"),
				.target(name: "Tunnel"),
				.target(name: "Wire"),
				.product(name: "DequeModule", package: "swift-collections"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "NetstackTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Netstack"),
				.target(name: "Transport"),
				.target(name: "Tunnel"),
				.target(name: "Wire"),
				.product(name: "BasicContainers", package: "swift-collections"),
				.product(name: "BitCollections", package: "swift-collections"),
				.product(name: "DequeModule", package: "swift-collections"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Dataplane",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Disco"),
				.target(name: "Keys"),
				.target(name: "PacketFilter"),
				.target(name: "RuntimeSupport"),
				.target(name: "Transport"),
				.target(name: "Tunnel"),
				.target(name: "Wire"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "DataplaneNative",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "Dataplane"),
				.target(name: "DERP"),
				.target(name: "DERPNative"),
				.target(name: "Disco"),
				.target(name: "Keys"),
				.target(name: "PacketFilter"),
				.target(name: "PlatformLibc"),
				.target(name: "RuntimeSupport"),
				.target(name: "Transport"),
				.target(name: "TransportNative"),
				.target(name: "Tunnel"),
				.target(name: "TunnelIO"),
				.product(name: "AsyncAlgorithms", package: "swift-async-algorithms"),
				.product(name: "Logging", package: "swift-log"),
				.product(name: "Metrics", package: "swift-metrics"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "DataplaneTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "Dataplane"),
				.target(name: "DataplaneNative"),
				.target(name: "DERP"),
				.target(name: "DERPNative"),
				.target(name: "Disco"),
				.target(name: "Keys"),
				.target(name: "Netstack"),
				.target(name: "PacketFilter"),
				.target(name: "PlatformFoundation"),
				.target(name: "PlatformLibc"),
				.target(name: "RuntimeSupport"),
				.target(name: "Transport"),
				.target(name: "TransportNative"),
				.target(name: "Tunnel"),
				.target(name: "TunnelIO"),
				.product(name: "AsyncAlgorithms", package: "swift-async-algorithms"),
				.product(name: "InMemoryLogging", package: "swift-log"),
				.product(name: "MetricsTestKit", package: "swift-metrics"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "Logging", package: "swift-log"),
				.target(name: "Wire"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "WireFuzzSupport",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Control"),
				.target(name: "CryptoPrimitives"),
				.target(name: "Dataplane"),
				.target(name: "DERP"),
				.target(name: "DERPNative"),
				.target(name: "Disco"),
				.target(name: "JSONSupport"),
				.target(name: "Keys"),
				.target(name: "Noise"),
				.target(name: "TailnetLock"),
				.target(name: "Transport"),
				.target(name: "TransportNative"),
				.target(name: "Tunnel"),
				.target(name: "Wire"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
			],
			path: "Tests/WireFuzzSupport",
			swiftSettings: languageSettings
		),
		.target(
			name: "Tailscale",
			dependencies: [
				.product(name: "Metrics", package: "swift-metrics"),
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "Dataplane"),
				.target(name: "DataplaneNative"),
				.target(name: "Disco"),
				.target(name: "DNS"),
				.target(name: "DNSNative"),
				.target(name: "Keys"),
				.target(name: "Netstack"),
				.target(name: "PlatformFoundation"),
				.target(name: "TailnetLock"),
				.target(name: "Transport"),
				.target(name: "TransportNative"),
				.target(name: "Tunnel"),
				.target(name: "TunnelIO"),
				.product(name: "AsyncAlgorithms", package: "swift-async-algorithms"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "Logging", package: "swift-log"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailscaleTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "DataplaneNative"),
				.target(name: "Disco"),
				.target(name: "DNS"),
				.target(name: "Keys"),
				.target(name: "Netstack"),
				.target(name: "PacketFilter"),
				.target(name: "PlatformFoundation"),
				.target(name: "TailnetLock"),
				.target(name: "Tailscale"),
				.target(name: "Transport"),
				.target(name: "TransportNative"),
				.target(name: "Tunnel"),
				.product(name: "Logging", package: "swift-log"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.target(name: "Dataplane"),
				.target(name: "TunnelIO"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "TailscaleNIO",
			dependencies: [
				.target(name: "Tailscale"),
				.product(name: "DequeModule", package: "swift-collections"),
				.product(name: "NIOCore", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailscaleNIOTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "Netstack"),
				.target(name: "Tailscale"),
				.target(name: "TailscaleNIO"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "TailscaleProxy",
			dependencies: [
				.target(name: "PlatformFoundation"),
				.target(name: "Tailscale"),
				.product(name: "Logging", package: "swift-log"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailscaleProxyTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "Netstack"),
				.target(name: "PlatformFoundation"),
				.target(name: "Tailscale"),
				.target(name: "TailscaleProxy"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "TailscaleHTTPS",
			dependencies: [
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "JSONSupport"),
				.target(name: "PlatformFoundation"),
				.target(name: "PlatformLibc"),
				.target(name: "Tailscale"),
				.target(name: "TailscaleNIO"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "Logging", package: "swift-log"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "_NIOFileSystem", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "SwiftASN1", package: "swift-asn1"),
				.product(name: "X509", package: "swift-certificates"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailscaleHTTPSTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "Netstack"),
				.target(name: "PlatformFoundation"),
				.target(name: "Tailscale"),
				.target(name: "TailscaleHTTPS"),
				.target(name: "TailscaleNIO"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "Logging", package: "swift-log"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOEmbedded", package: "swift-nio"),
				.product(name: "_NIOFileSystem", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "NIOTLS", package: "swift-nio"),
				.product(name: "SwiftASN1", package: "swift-asn1"),
				.product(name: "X509", package: "swift-certificates"),
			],
			swiftSettings: languageSettings
		),
		// Complete fixture operations for external adapter tests, never linked by core consumers.
		.target(
			name: "TailscaleTestSupport",
			dependencies: [
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "JSONSupport"),
				.target(name: "PlatformFoundation"),
				.target(name: "Tailscale"),
				.target(name: "TailscaleHTTPS"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "_NIOFileSystem", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "SwiftASN1", package: "swift-asn1"),
				.product(name: "X509", package: "swift-certificates"),
			],
			path: "Tests/TailscaleTestSupport",
			swiftSettings: languageSettings
		),
		.target(
			name: "TailscaleURLSession",
			dependencies: [
				.target(name: "TailscaleProxy"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailscaleURLSessionTests",
			dependencies: [
				.target(name: "TailscaleURLSession"),
				.product(name: "NIOCore", package: "swift-nio"),
				.target(name: "TailscaleProxy"),
			],
			swiftSettings: languageSettings
		),
		// Platform-independent browser networking, consumed through the adapter facade.
		.target(
			name: "TailscaleBrowserSupport",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Compatibility"),
				.target(name: "Control"),
				.target(name: "Dataplane"),
				.target(name: "DERP"),
				.target(name: "JSONSupport"),
				.target(name: "Keys"),
				.target(name: "Netstack"),
				.target(name: "Noise"),
				.target(name: "PacketFilter"),
				.target(name: "PlatformFoundation"),
				.target(name: "RuntimeSupport"),
				.target(name: "TailnetLock"),
				.target(name: "Transport"),
				.target(name: "Tunnel"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOHPACK", package: "swift-nio-http2"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOHTTP2", package: "swift-nio-http2"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
				.product(name: "NIOTLS", package: "swift-nio"),
			],
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailscaleBrowserSupportTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "Control"),
				.target(name: "Keys"),
				.target(name: "TailscaleBrowserSupport"),
			],
			swiftSettings: languageSettings
		),
		.target(
			name: "Tailcat",
			dependencies: [
				.product(name: "Metrics", package: "swift-metrics"),
				.target(name: "BART"),
				.target(name: "CBOR"),
				.target(name: "Compatibility"),
				.target(name: "Control"),
				.target(name: "ControlNative"),
				.target(name: "Dataplane"),
				.target(name: "DataplaneNative"),
				.target(name: "Disco"),
				.target(name: "JSONSupport"),
				.target(name: "Keys"),
				.target(name: "Netstack"),
				.target(name: "PacketFilter"),
				.target(name: "PlatformFoundation"),
				.target(name: "Tailscale"),
				.target(name: "Transport"),
				.target(name: "TransportNative"),
				.target(name: "Tunnel"),
				.target(name: "TunnelIO"),
				.product(name: "AsyncAlgorithms", package: "swift-async-algorithms"),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "Serialization", package: "swift-serialization"),
				.product(name: "SerializationJSON", package: "swift-serialization"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "_NIOFileSystem", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
			],
			swiftSettings: languageSettings
		),
		// An in-process relay pair for core Tailcat tests.
		.target(
			name: "TailcatTestSupport",
			dependencies: [
				.target(name: "DataplaneNative"),
				.target(name: "Keys"),
				.target(name: "Tailcat"),
				.product(name: "NIOCore", package: "swift-nio"),
			],
			path: "Tests/TailcatTestSupport",
			swiftSettings: languageSettings
		),
		.testTarget(
			name: "TailcatTests",
			dependencies: [
				.target(name: "BART"),
				.target(name: "CBOR"),
				.target(name: "ControlNative"),
				.target(name: "Keys"),
				.target(name: "PlatformFoundation"),
				.target(name: "Tailcat"),
				.target(name: "TailcatTestSupport"),
				.target(name: "TailscaleTestSupport"),
				.target(name: "Tailscale"),
				.product(name: "NIOCore", package: "swift-nio"),
				.product(name: "NIOHTTP1", package: "swift-nio"),
				.product(name: "NIOPosix", package: "swift-nio"),
				.product(name: "NIOSSL", package: "swift-nio-ssl"),
			],
			resources: [
				.copy("Resources")
			],
			swiftSettings: languageSettings
		),
	],
	swiftLanguageModes: [.v6]
)
// MARK: - END exact copy of the root Package.swift

// MARK: - Interop

// Development-only package: the root modules compile here from the symlinked
// Sources and Tests, so the scenarios use ordinary `package` declarations.
// ArgumentParser and the command-line entry points stay out of the root graph.
package.dependencies += [
	.package(url: "https://github.com/apple/swift-argument-parser.git", exact: "1.8.2"),
]
package.products += [
	.executable(name: "TunnelInterop", targets: ["TunnelInterop"]),
	.executable(name: "DERPInterop", targets: ["DERPInterop"]),
	.executable(name: "ControlNoiseInterop", targets: ["ControlNoiseInterop"]),
	.executable(name: "ControlRegistrationInterop", targets: ["ControlRegistrationInterop"]),
	.executable(name: "ControlMapInterop", targets: ["ControlMapInterop"]),
	.executable(name: "DiscoCryptoInterop", targets: ["DiscoCryptoInterop"]),
	.executable(name: "NetstackDeviceInterop", targets: ["NetstackDeviceInterop"]),
	.executable(name: "TailcatInterop", targets: ["TailcatInterop"]),
]
package.targets += [
	.target(
		name: "_InteropSupport",
		dependencies: [
			.target(name: "PlatformFoundation"),
			.target(name: "DataplaneNative"),
			.target(name: "DERPNative"),
			.target(name: "ControlNative"),
			.target(name: "BART"),
			.target(name: "Control"),
			.target(name: "DERP"),
			.target(name: "Dataplane"),
			.target(name: "Disco"),
			.target(name: "Keys"),
			.target(name: "Netstack"),
			.target(name: "Noise"),
			.target(name: "PacketFilter"),
			.target(name: "Transport"),
			.target(name: "Tunnel"),
			.target(name: "TunnelIO"),
			.target(name: "Wire"),
			.target(name: "Tailcat"),
			.target(name: "Tailscale"),
			.product(name: "NIOCore", package: "swift-nio"),
			.product(name: "NIOPosix", package: "swift-nio"),
			.product(name: "NIOSSL", package: "swift-nio-ssl"),
			.product(name: "AsyncAlgorithms", package: "swift-async-algorithms"),
		],
		path: "InteropSupport",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "TunnelInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "TunnelInterop",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "DERPInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "DERPInterop",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "ControlNoiseInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "ControlNoiseInterop",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "ControlRegistrationInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "ControlRegistrationInterop",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "ControlMapInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "ControlMapInterop",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "DiscoCryptoInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "DiscoCryptoInterop",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "NetstackDeviceInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "NetstackDeviceInterop",
		swiftSettings: languageSettings
	),
	.executableTarget(
		name: "TailcatInterop",
		dependencies: [
			.target(name: "_InteropSupport"),
			.product(name: "ArgumentParser", package: "swift-argument-parser"),
		],
		path: "TailcatInterop",
		swiftSettings: languageSettings
	),
]
