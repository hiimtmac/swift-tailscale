// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_netcheck::https at b44db0da2dc2; live reference tests also run deterministically here.
import Control
import Testing
@testable import TransportNative

@testable import Transport

@Suite("HTTPS latency sampling", .timeLimit(.minutes(1)))
struct HTTPSLatencyTests {
	@Test("basic_test")
	func basic() async throws {
		let clock = NetworkManualClock()
		var client = ScriptedLatencyClient(
			clock: clock,
			samples: [.milliseconds(90), .milliseconds(12)]
		)
		let latency = try await HTTPSLatency.measure(client: &client, clock: clock)
		#expect(latency == .milliseconds(12))
		#expect(client.requests == 2)
	}

	@Test("repeated")
	func repeated() async throws {
		let clock = NetworkManualClock()
		var client = ScriptedLatencyClient(
			clock: clock,
			samples: Array(repeating: .milliseconds(8), count: 10)
		)
		for _ in 0..<10 {
			let latency = try await HTTPSLatency.request(
				client: &client,
				clock: clock,
				failOnStatus: true
			)
			#expect(latency == .milliseconds(8))
		}
		#expect(client.requests == 10)
	}

	@Test("Warmup errors are ignored, samples are averaged, body drain is excluded")
	func average() async throws {
		let clock = NetworkManualClock()
		var client = ScriptedLatencyClient(
			clock: clock,
			samples: [.seconds(1), .milliseconds(10), .milliseconds(20)],
			statuses: [503, 200, 204],
			drain: .seconds(3)
		)
		let latency = try await HTTPSLatency.measure(
			client: &client,
			clock: clock,
			configuration: .init(warmupCount: 1, sampleCount: 2)
		)
		#expect(latency == .milliseconds(15))
	}

	@Test("Averaging truncates fractional nanoseconds like Rust Duration")
	func nanoseconds() async throws {
		let clock = NetworkManualClock()
		var client = ScriptedLatencyClient(clock: clock, samples: [.nanoseconds(1), .nanoseconds(2)])
		let latency = try await HTTPSLatency.measure(
			client: &client,
			clock: clock,
			configuration: .init(warmupCount: 0, sampleCount: 2)
		)
		#expect(latency == .nanoseconds(1))
	}

	@Test("Status policy and zero samples", arguments: [true, false])
	func status(strict: Bool) async throws {
		let clock = NetworkManualClock()
		var client = ScriptedLatencyClient(clock: clock, samples: [.milliseconds(10)], statuses: [503])
		do {
			let latency = try await HTTPSLatency.measure(
				client: &client,
				clock: clock,
				configuration: .init(warmupCount: 0, sampleCount: 1, failOnStatus: strict)
			)
			#expect(!strict)
			#expect(latency == .milliseconds(10))
		} catch {
			#expect(strict && error == .httpStatus)
		}
		await #expect(throws: NetworkCheckError.invalidParameter) {
			try await HTTPSLatency.measure(
				client: &client,
				clock: clock,
				configuration: .init(sampleCount: 0)
			)
		}
		#expect(client.requests == 1)
	}
}

private struct ScriptedLatencyClient: LatencyHTTPClient {
	let clock: NetworkManualClock
	var samples: [Duration]
	var statuses: [Int] = []
	var drain: Duration = .zero
	var requests = 0

	mutating func prepare() async throws(NetworkCheckError) {
		await clock.advance(by: drain)
	}

	mutating func headers() async throws(NetworkCheckError) -> Int {
		let index = requests
		requests += 1
		await clock.advance(by: samples[index])
		return statuses.isEmpty ? 200 : statuses[index]
	}
}
