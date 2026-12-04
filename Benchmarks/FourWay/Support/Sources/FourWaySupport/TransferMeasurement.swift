// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One observation at each boundary, outside the per-buffer transfer loop.
/// The elapsed window covers all concurrently offered payload transfers.
public actor TransferMeasurement {
	private var first: ContinuousClock.Instant?
	private var last: ContinuousClock.Instant?
	private let clock = ContinuousClock()
	private var warmed = 0

	public init() {}

	public func begin(configuration: DriverConfiguration) async throws(DriverError) {
		warmed += 1
		if warmed == configuration.connections {
			try configuration.write("warm", json: "{\"connections\":\(warmed)}")
		}
		try await configuration.wait("payload", clock: clock)
		if first == nil { first = clock.now }
	}

	public func finish() {
		last = clock.now
	}

	public func nanoseconds() throws(DriverError) -> Int64 {
		guard let first, let last else { throw .invalidConfiguration }
		return DriverConfiguration.nanoseconds(first.duration(to: last))
	}
}
