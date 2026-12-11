// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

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
