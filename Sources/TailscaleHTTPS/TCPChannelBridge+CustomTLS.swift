// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore
public import NIOSSL
@_spi(AdapterSupport) public import TailscaleNIO

extension TCPChannelBridge {
	/// Installs a TLS server handler for your own `NIOSSLContext` (custom
	/// certificates, client-certificate authentication) with the bridge's close
	/// handling, for pipelines you build in `TCPChannelBridge.withChannel(stream:on:setup:body:)`.
	/// Add your protocol handlers after it.
	///
	/// A plain `NIOSSLServerHandler` on a bridged channel can lose the final
	/// close_notify: a peer that answers your close with its own close_notify is
	/// then reported as `NIOSSLError.uncleanShutdown` after NIOSSL's shutdown
	/// timer (difference NS1). These handlers wait for that orderly exchange, and
	/// a ragged EOF still reports `uncleanShutdown`.
	///
	/// Call it on the channel's event loop, as `setup` does.
	public static func addTLSServerHandlers(
		to channel: any Channel,
		context: NIOSSLContext
	) throws(any Error) {
		let drain = TLSShutdownDrain(eventLoop: channel.eventLoop)
		try channel.pipeline.syncOperations.addHandlers(
			drain,
			NIOSSLServerHandler(context: context),
			TLSShutdownObserver(drain: drain)
		)
	}

	/// The client counterpart of ``addTLSServerHandlers(to:context:)``.
	/// `serverHostname` is sent as SNI and checked against the server's
	/// certificate; with `nil`, NIOSSL sends no SNI and checks the certificate
	/// against the peer's tailnet IP address instead.
	public static func addTLSClientHandlers(
		to channel: any Channel,
		context: NIOSSLContext,
		serverHostname: String?
	) throws(any Error) {
		let drain = TLSShutdownDrain(eventLoop: channel.eventLoop)
		try channel.pipeline.syncOperations.addHandlers(
			drain,
			NIOSSLClientHandler(context: context, serverHostname: serverHostname),
			TLSShutdownObserver(drain: drain)
		)
	}
}
