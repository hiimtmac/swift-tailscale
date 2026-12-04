// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Independent latest-value observation. Slow consumers may skip intermediate
/// snapshots. A suspended next() is the only retained subscription; dropping an
/// iterator between calls needs no cleanup task. Cancellation throws cancelled.
public struct NodeUpdates<Element: Sendable>: AsyncSequence, Sendable {
	public typealias Failure = NodeError
	let read: @Sendable (UInt64?) async throws(NodeError) -> (UInt64, Element)?

	public func makeAsyncIterator() -> AsyncIterator {
		AsyncIterator(read: read)
	}

	public struct AsyncIterator: AsyncIteratorProtocol {
		let read: @Sendable (UInt64?) async throws(NodeError) -> (UInt64, Element)?
		var revision: UInt64?
		var finished = false

		public mutating func next() async throws(NodeError) -> Element? {
			guard !finished else { return nil }
			do {
				guard let (revision, value) = try await read(revision) else {
					finished = true
					return nil
				}
				self.revision = revision
				return value
			} catch {
				finished = true
				throw error
			}
		}
	}
}
