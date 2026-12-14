// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

extension TCPChannelBridge {
	/// Transport-owned bounds, independent of framework parser/body limits and
	/// the core TCP rings. Frameworks must also bound their own decoded queues.
	public struct Limits: Sendable {
		public let readChunkBytes: Int
		public let pendingWriteBytes: Int
		public let pendingWriteCount: Int

		public init(
			readChunkBytes: Int = 16_384,
			pendingWriteBytes: Int = 262_144,
			pendingWriteCount: Int = 256
		) {
			precondition(readChunkBytes > 0 && pendingWriteBytes > 0 && pendingWriteCount > 0)
			self.readChunkBytes = readChunkBytes
			self.pendingWriteBytes = pendingWriteBytes
			self.pendingWriteCount = pendingWriteCount
		}
	}
}

extension TCPChannelBridge.Limits {
	/// Write watermarks with `high` at the given bound and `low` at half of it,
	/// always within NIO's `1 <= low <= high`, so even a one-byte limit gives a
	/// valid value instead of trapping in `WriteBufferWaterMark`. When the two
	/// meet, the channel is writable only while its queue is below `high`.
	@_spi(AdapterSupport)
	public static func writeBufferWaterMark(high: Int) -> ChannelOptions.Types.WriteBufferWaterMark {
		let high = max(1, high)
		return .init(low: max(1, high / 2), high: high)
	}
}
