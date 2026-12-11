// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One receive owner. Drain the preceding body before starting the next sample.
protocol LatencyHTTPClient: ~Copyable {
	mutating func prepare() async throws(NetworkCheckError)

	mutating func headers() async throws(NetworkCheckError) -> Int
}

enum HTTPSLatency {
	static func measure<Client: LatencyHTTPClient & ~Copyable, C: Clock<Duration>>(
		client: inout Client,
		clock: C,
		configuration: HTTPSLatencyConfiguration = .init()
	) async throws(NetworkCheckError) -> Duration {
		guard configuration.sampleCount > 0, configuration.warmupCount >= 0 else {
			throw .invalidParameter
		}
		for _ in 0..<configuration.warmupCount {
			guard !Task.isCancelled else { throw .cancelled }
			do {
				_ = try await request(
					client: &client,
					clock: clock,
					failOnStatus: configuration.failOnStatus
				)
			} catch {
				// Warmup results are discarded; the samples below report failures.
			}
		}
		var total = Duration.zero
		for _ in 0..<configuration.sampleCount {
			total += try await request(
				client: &client,
				clock: clock,
				failOnStatus: configuration.failOnStatus
			)
		}
		// Rust Duration division truncates to whole nanoseconds.
		let average = (total / configuration.sampleCount).components
		return .seconds(average.seconds) + .nanoseconds(average.attoseconds / 1_000_000_000)
	}

	static func request<Client: LatencyHTTPClient & ~Copyable, C: Clock<Duration>>(
		client: inout Client,
		clock: C,
		failOnStatus: Bool
	) async throws(NetworkCheckError) -> Duration {
		guard !Task.isCancelled else { throw .cancelled }
		try await client.prepare()
		let start = clock.now
		let status = try await client.headers()
		let elapsed = start.duration(to: clock.now)
		guard !failOnStatus || (200..<300).contains(status) else { throw .httpStatus }
		return elapsed
	}
}
