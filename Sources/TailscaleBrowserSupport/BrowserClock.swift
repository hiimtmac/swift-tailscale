// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@_spi(BrowserSupport)
public struct BrowserClock: Clock {
	public typealias Instant = ContinuousClock.Instant
	public init() {}
	public var now: Instant { ContinuousClock().now }
	public var minimumResolution: Duration { ContinuousClock().minimumResolution }
	public func sleep(until deadline: Instant, tolerance: Duration?) async throws(any Error) {
		try await BrowserCoreHost.provider.sleep(until: deadline)
	}
}
