// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package struct HTTPSLatencyConfiguration: Sendable {
	package var warmupCount: Int
	package var sampleCount: Int
	package var failOnStatus: Bool

	package init(
		warmupCount: Int = 1,
		sampleCount: Int = 1,
		failOnStatus: Bool = true
	) {
		self.warmupCount = warmupCount
		self.sampleCount = sampleCount
		self.failOnStatus = failOnStatus
	}
}
