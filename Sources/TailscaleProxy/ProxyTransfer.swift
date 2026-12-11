// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Runs a proxied connection's two directions, shared with other proxy servers
/// through the adapter SPI. A ``ProxyPumpFailure`` (a failed destination)
/// leaves the other direction up to `drainTimeout` to deliver what it already
/// has, as Go's net/socks5 does; any other failure ends both.
@_spi(AdapterSupport) public struct ProxyTransfer: Sendable {
	let drainTimeout: Duration

	public init(drainTimeout: Duration) {
		self.drainTimeout = drainTimeout
	}

	public func run(
		clock: some Clock<Duration>,
		upload: @escaping @Sendable () async throws(any Error) -> Void,
		download: @escaping @Sendable () async throws(any Error) -> Void
	) async throws(any Error) {
		try await withThrowingTaskGroup(of: Void.self) { pumps in
			defer { pumps.cancelAll() }
			pumps.addTask { try await upload() }
			pumps.addTask { try await download() }
			do {
				try await pumps.next()
			} catch let first as ProxyPumpFailure {
				// Go preserves unread response bytes when writing to a dead socket
				// fails. Bound that drain if the surviving endpoint stops reading.
				pumps.addTask {
					try await clock.sleep(for: drainTimeout)
					throw ProxyConnectionError.timedOut
				}
				do {
					try await pumps.next()
				} catch { /* Preserve the initiating write failure after bounded draining. */  }
				throw first
			}
			try await pumps.next()
		}
	}
}
