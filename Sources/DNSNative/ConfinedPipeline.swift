// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// EmbeddedChannel confinement for NIO handlers driven over a non-NIO byte
// stream (a tailnet TCP connection).
package import NIOCore
package import NIOEmbedded
import NIOPosix

/// An in-memory NIO pipeline confined to one event loop. `EmbeddedChannel`
/// may be used only on the thread that created it, and an async caller resumes
/// on other threads after each suspension, so every channel operation runs as a
/// task submitted to the same loop. Bytes cross between steps as values.
package struct ConfinedPipeline: Sendable {
	private struct State {
		let channel: EmbeddedChannel
		/// Set once the handlers have seen the connection end.
		var ended = false
	}

	private let loop: any EventLoop
	/// Emptied on the loop at close, so the channel is also released there.
	private let state: NIOLoopBoundBox<State?>

	/// Builds the channel on one of the shared loops and activates it.
	/// `remoteAddress` is the peer the stream reaches, when it is an address:
	/// NIOSSL verifies an IP-literal server, which has no SNI name, against the
	/// channel's remote address. Without one, a placeholder address is used.
	package static func make(
		remoteAddress: SocketAddress? = nil,
		_ configure: @escaping @Sendable (EmbeddedChannel) throws -> Void
	) async throws -> Self {
		let loop = MultiThreadedEventLoopGroup.singleton.next()
		return try await loop.submit {
			let channel = EmbeddedChannel()
			try configure(channel)
			// An embedded connect completes at once; its future is not awaited.
			_ = try channel.connect(to: remoteAddress ?? SocketAddress(ipAddress: "127.0.0.1", port: 1))
			channel.embeddedEventLoop.run()
			return Self(loop: loop, state: NIOLoopBoundBox(State(channel: channel), eventLoop: loop))
		}.get()
	}

	/// Runs `body` with the channel on its loop, then runs the tasks handlers
	/// scheduled on the embedded loop (NIOSSL defers work that way).
	package func run<R: Sendable>(_ body: @escaping @Sendable (EmbeddedChannel) throws -> R) async throws -> R {
		let box = state
		return try await loop.submit {
			guard let channel = box.value?.channel else { throw ChannelError.ioOnClosedChannel }
			let result = try body(channel)
			channel.embeddedEventLoop.run()
			return result
		}.get()
	}

	/// Writes `inbound` (or signals the peer's close) and returns what the
	/// pipeline wrote toward the peer and decoded for the application.
	package func step<Part: Sendable>(
		inbound: [UInt8]?,
		closed: Bool = false,
		as: Part.Type
	) async throws -> (outbound: [UInt8], parts: [Part]) {
		try await run { channel in
			if let inbound { try channel.writeInbound(ByteBuffer(bytes: inbound)) }
		}
		if closed { try await end() }
		return try await run { channel in
			var outbound: [UInt8] = []
			while let bytes = try channel.readOutbound(as: ByteBuffer.self) { outbound += Array(buffer: bytes) }
			var parts: [Part] = []
			while let part = try channel.readInbound(as: Part.self) { parts.append(part) }
			return (outbound, parts)
		}
	}

	/// Writes an application value toward the peer without waiting for it:
	/// NIOSSL holds writes until its handshake completes, and
	/// `EmbeddedChannel.writeOutbound` would block the loop until then.
	package func write<Part: Sendable>(_ part: Part) async throws {
		try await run { channel in channel.writeAndFlush(part, promise: nil) }
	}

	/// Tells the handlers the connection ended, once: by the peer's close
	/// during a step, or at ``close()`` if it never closed.
	private func end() async throws {
		let box = state
		try await loop.submit {
			guard var current = box.value else { throw ChannelError.ioOnClosedChannel }
			guard !current.ended else { return }
			current.ended = true
			box.value = current
			current.channel.pipeline.fireChannelInactive()
			current.channel.embeddedEventLoop.run()
		}.get()
	}

	/// Ends the pipeline. The tailnet stream is closed by its own scope, so the
	/// handlers first see the connection end (NIOSSL would otherwise wait for a
	/// close_notify reply that cannot arrive), then the channel is finished.
	/// Finishing closes the embedded channel itself, which reports inactivity
	/// once more; NIO's handlers treat a repeated inactive event as a no-op.
	package func close() async {
		let box = state
		// Closing is best effort: the stream is already done, and a loop that
		// shut down has released the channel with it.
		try? await end()
		try? await loop.submit {
			if let channel = box.value?.channel {
				_ = try? channel.finish(acceptAlreadyClosed: true)
			}
			box.value = nil
		}.get()
	}
}
