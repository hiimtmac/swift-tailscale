// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark

extension Runner {
	static func registerUDPRecoveryBenchmarks() {
		let config = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		Benchmark("udpSocket.allocationControl", configuration: config) { _ in
			blackHole([UInt8](repeating: 0, count: identity(37)))
		}
		for recovering in [false, true] {
			Benchmark("udpSocket.\(recovering ? "recovering" : "raw")Loopback256", configuration: config) { _ in
				let count = try await UDPRecoveryWorkload.run(recovering: recovering)
				precondition(count == 256 * 128)
				blackHole(count)
			}
		}
	}
}
