// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore
public import Tailscale

/// Runs one NIO connection inside an already-owned TCP stream scope. The caller
/// owns the node, listener, event loop and connection admission policy.
public struct TCPChannelBridge: Sendable {
	public let limits: Limits
	private let includeAddressHost: Bool

	public init(limits: Limits = .init()) {
		self.limits = limits
		self.includeAddressHost = false
	}

	// gRPC reads SocketAddress.host rather than its numeric ipAddress. Keep
	// that extra address storage confined to consumers which require it.
	@_spi(AdapterSupport) public init(
		limits: Limits,
		includeAddressHost: Bool
	) {
		self.limits = limits
		self.includeAddressHost = includeAddressHost
	}

	/// Installs the protocol pipeline before activation or delivery of any bytes.
	/// Complete graceful protocol shutdown inside `body`. Returning, throwing or
	/// cancellation aborts pending I/O and joins both pumps; protocol handlers
	/// cannot hold scope cleanup open waiting for a peer.
	/// A channel retained outside this scope stays closed and cannot retain TCP.
	public func withChannel<Value: Sendable, Output: Sendable>(
		stream: borrowing TCPStream,
		on eventLoop: any EventLoop,
		setup: @escaping @Sendable (any Channel) -> EventLoopFuture<Value>,
		body: @Sendable (Value) async throws(any Error) -> Output
	) async throws(ChannelBridgeFailure) -> Output {
		try await withChannel(
			stream: stream,
			on: eventLoop,
			configure: { channel in try await eventLoop.flatSubmit { setup(channel) }.get() },
			body: body
		)
	}

	/// Async configuration for framework factories such as gRPC's wrapped
	/// channel. Complete pipeline setup here; no input arrives until it returns.
	public func withChannel<Value: Sendable, Output: Sendable>(
		stream: borrowing TCPStream,
		on eventLoop: any EventLoop,
		configure: @Sendable (any Channel) async throws(any Error) -> Value,
		body: @Sendable (Value) async throws(any Error) -> Output
	) async throws(ChannelBridgeFailure) -> Output {
		let channel: StreamChannel
		do {
			channel = try StreamChannel(
				eventLoop: eventLoop,
				local: stream.localEndpoint,
				remote: stream.remoteEndpoint,
				limits: limits,
				includeAddressHost: includeAddressHost
			)
		} catch {
			throw .configuration(error)
		}
		let receiver = stream.receiver
		let sender = stream.sender
		return try await withTaskCancellationHandler { () async throws(ChannelBridgeFailure) -> Output in
			let value: Value
			do {
				try await stream.setNoDelay(true)
				value = try await configure(channel)
				try Task.checkCancellation()
				try await eventLoop.submit { channel.activate() }.get()
			} catch {
				await channel.abortSetup()
				if error is CancellationError { throw .cancelled }
				throw .configuration(error)
			}
			// Capabilities do not own the socket. All three child tasks are cancelled
			// and joined before returning to the borrowed stream's owner.
			async let _: Void = channel.receive(from: receiver)
			async let _: Void = channel.send(using: sender)
			async let _: Void = channel.watchPeerClose(from: receiver)
			let result: Output
			do {
				result = try await body(value)
			} catch {
				await channel.stop()
				throw .application(error)
			}
			// Decide cancellation when the body returns. Cancellation that arrives
			// only while teardown joins the pumps must not discard a result the
			// body already produced; a service group that stops its siblings as
			// soon as a server finishes reaches this window routinely.
			let cancelledDuringBody = Task.isCancelled
			await channel.stop()
			// Scope exit cancels and joins a read already suspended in TCP. Pump
			// failures never replace an error thrown by the application body.
			if let failure = channel.failure { throw .transport(failure) }
			if cancelledDuringBody { throw .cancelled }
			return result
		} onCancel: {
			channel.requestStop()
		}
	}
}
