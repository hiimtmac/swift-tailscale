// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore
import NIOTLS

/// Installed immediately above TLS; only an orderly TLS exchange enables the
/// lower drain. A failed handshake or expired shutdown timer must not wait on IO.
@_spi(AdapterSupport) public final class TLSShutdownObserver: ChannelDuplexHandler, Sendable {
	public typealias InboundIn = ByteBuffer
	public typealias OutboundIn = ByteBuffer
	let drain: TLSShutdownDrain

	public init(drain: TLSShutdownDrain) {
		self.drain = drain
	}

	public func userInboundEventTriggered(
		context: ChannelHandlerContext,
		event: Any
	) {
		if case .shutdownCompleted = event as? TLSUserEvent {
			drain.state.value.shutdownCompleted = true
		}
		context.fireUserInboundEventTriggered(event)
	}

	/// NS1: with remote half-closure allowed, NIOSSL 2.37.6 ignores the peer's
	/// close_notify once its own shutdown has started, waits for its shutdown
	/// timer and reports the peer's FIN as `uncleanShutdown`. A full close ends
	/// half-closure anyway, so stop advertising it and NIOSSL completes the
	/// shutdown on close_notify. Remove when the pinned NIOSSL does so itself.
	/// <doc:ChannelBridge#NS1-TLS-close-after-a-local-shutdown>
	public func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		if mode == .all, let options = context.channel.syncOptions {
			do {
				try options.setOption(ChannelOptions.allowRemoteHalfClosure, value: false)
			} catch {
				// A closed channel has no shutdown left to complete, and a channel
				// without the option never advertised half-closure to NIOSSL.
			}
		}
		context.close(mode: mode, promise: promise)
	}
}
