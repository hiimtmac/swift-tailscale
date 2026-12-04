// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformFoundation

/// Validated, owned request settings captured by concurrent request workers.
/// Argument Parser property wrappers stay outside the request path.
struct FetchOptions: Sendable {
	let url: URL
	let requests: Int
	let concurrency: Int
	let freshConnections: Bool
	let expectedBytes: Int?

	func seconds(_ duration: Duration) -> Double {
		Double(duration.components.seconds) + Double(duration.components.attoseconds) / 1e18
	}

	func report(
		elapsed: Duration,
		latencies: [Double]
	) {
		let ordered = latencies.sorted()
		print(
			"HTTP_FETCH requests=\(requests) concurrency=\(concurrency) fresh=\(freshConnections) seconds=\(seconds(elapsed)) p50=\(ordered[ordered.count / 2]) p95=\(ordered[min(ordered.count - 1, ordered.count * 95 / 100)])"
		)
	}
}
