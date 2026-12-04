// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore
import NIOSSL
public import Tailscale
@_spi(AdapterSupport) public import TailscaleNIO

extension TCPChannelBridge {
	/// Serves one accepted tailnet connection over TLS with the managed
	/// certificate, the per-connection half of Go's `tsnet.Server.ListenTLS`.
	/// `body` reads and writes plaintext; the handshake, renewal (each
	/// connection takes the current certificate) and close-notify are handled
	/// here. No ALPN protocol is offered; HTTP and gRPC servers should use their
	/// adapters' `.managed` transport security instead.
	///
	/// Accept with the node's listener as usual and call this inside each
	/// connection's scope; <doc:ManagedHTTPSGettingStarted> shows a bounded loop.
	///
	/// The certificate must be running and ready: `ready()` has returned.
	public func withTLSConnection<Output: Sendable>(
		stream: borrowing TCPStream,
		on eventLoop: any EventLoop,
		certificate: ManagedCertificate,
		body: @Sendable (NIOAsyncChannel<ByteBuffer, ByteBuffer>) async throws(any Error) -> Output
	) async throws(ChannelBridgeFailure) -> Output {
		try await withChannel(
			stream: stream,
			on: eventLoop,
			setup: { channel in
				channel.eventLoop.makeCompletedFuture {
					let context = try certificate.context(.none)
					let drain = TLSShutdownDrain(eventLoop: channel.eventLoop)
					try channel.pipeline.syncOperations.addHandlers(
						drain,
						NIOSSLServerHandler(context: context),
						TLSShutdownObserver(drain: drain)
					)
					return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			},
			body: body
		)
	}
}
