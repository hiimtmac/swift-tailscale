// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import TunnelIO

/// Yields batched socket reads one datagram at a time for sequential tests.
struct DatagramIterator {
	private var base: NIOAsyncChannelInboundStream<[UDPDriver.Datagram]>.AsyncIterator
	private var pending: [UDPDriver.Datagram] = []
	private var index = 0

	init(_ stream: NIOAsyncChannelInboundStream<[UDPDriver.Datagram]>) {
		base = stream.makeAsyncIterator()
	}

	@concurrent mutating func next() async throws -> UDPDriver.Datagram? {
		while index == pending.count {
			guard let batch = try await base.next() else { return nil }
			pending = batch
			index = 0
		}
		defer { index += 1 }
		return pending[index]
	}
}
