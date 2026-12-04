// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Live ts_netcheck tests at b44db0da2dc2. Same public hosts/map as the reference.
import Control
import PlatformFoundation
import Testing
import Transport
@testable import TransportNative

@Suite("ts_netcheck::https::test", .timeLimit(.minutes(1)))
struct NetcheckLiveTests {
	@Test(
		"basic_test",
		.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_NETCHECK_LIVE_MAP"] != nil)
	)
	func basic() async throws {
		var server = DerpServer()
		server.hostname = "derp1f.tailscale.com"
		let sample = await HTTPSProbe.measure(server: server, clock: ContinuousClock())
		#expect(sample != nil)
	}

	@Test(
		"repeated",
		.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_NETCHECK_LIVE_MAP"] != nil)
	)
	func repeated() async throws {
		var server = DerpServer()
		server.hostname = "derp1f.tailscale.com"
		// Ten requests on one connection, as in the original diagnostic test.
		let sample = await HTTPSProbe.measure(
			server: server,
			configuration: .init(warmupCount: 0, sampleCount: 10),
			clock: ContinuousClock()
		)
		#expect(sample != nil)
	}
}

@Suite("ts_netcheck::derp_latency::test", .timeLimit(.minutes(1)))
struct NetcheckLiveMapTests {
	@Test("map", .enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_NETCHECK_LIVE_MAP"] != nil))
	func map() async throws {
		// The runner downloads https://login.tailscale.com/derpmap/default, matching Rust.
		let path = try #require(ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_NETCHECK_LIVE_MAP"])
		let bytes = try Array(Data(contentsOf: URL(filePath: path)))
		let map = try ControlJSON.decode(DerpMap.self, from: bytes.span)
		let clock = ContinuousClock()
		let result = await DERPLatency.measure(map: map, clock: clock) { server, configuration in
			await HTTPSProbe.measure(server: server, configuration: configuration, clock: clock)
		}
		#expect(!result.isEmpty)
		#expect(zip(result, result.dropFirst()).allSatisfy { $0.latency <= $1.latency })
	}
}
