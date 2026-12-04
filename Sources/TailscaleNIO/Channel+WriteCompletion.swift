// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

extension Channel {
	/// Flushes preceding writes and waits until this TCP bridge has copied them
	/// into its core TCP buffers. This is not a remote acknowledgement.
	///
	/// Await this between bounded producer chunks to prevent an async framework
	/// writer from enqueueing an unlimited burst ahead of writability feedback.
	/// Use inside `TCPChannelBridge.withChannel`; its cancellation closes the
	/// connection and completes pending barriers. Other transports may reject
	/// this event with `ChannelError.operationUnsupported`.
	public func flushAndWaitForWrites() async throws(ChannelBridgeFailure) {
		do {
			try await triggerUserOutboundEvent(StreamWriteBarrier()).get()
		} catch {
			throw .transport(error)
		}
	}
}

extension Channel {
	/// The same barrier as `flushAndWaitForWrites()`, returned without waiting so
	/// a paced producer can prepare its next chunk while this one drains.
	@_spi(AdapterSupport) public func flushWriteBarrier() -> EventLoopFuture<Void> {
		triggerUserOutboundEvent(StreamWriteBarrier())
	}
}

struct StreamWriteBarrier: Sendable {}
