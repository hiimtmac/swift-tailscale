// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark

extension Runner {
	// Exercises the harness only. This is not a Tailscale performance measurement.
	static func registerScaffoldBenchmarks() {
		Benchmark(
			"placeholder.integerSum",
			configuration: .init(
				metrics: [.wallClock, .mallocCountTotal],
				maxDuration: .seconds(3),
				maxIterations: 1_000_000,
				thresholds: [
					.wallClock: .init(relative: [.p50: 5]),
					.mallocCountTotal: .init(absolute: [.p50: 0]),
				]
			)
		) { _ in
			var sum: UInt64 = 0
			for value in UInt64(0)..<10_000 {
				sum &+= value
				blackHole(sum)
			}
			blackHole(sum)
		}
	}
}
