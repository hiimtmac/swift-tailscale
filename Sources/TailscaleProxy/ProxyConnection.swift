// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Tailscale

struct ProxyConnection: Sendable {
	let connection: NIOAsyncChannel<ProxyMessage, ByteBuffer>
	let protocolKind: ProxyProtocol
	let handshakeTimeout: Duration
	let dialTimeout: Duration

	func run<C: Clock<Duration>>(
		node: TailscaleNode,
		clock: C
	) async throws(ProxyConnectionError) {
		let establishment = ProxyEstablishment<C.Instant>()
		let handshakeDeadline = clock.now.advanced(by: handshakeTimeout)
		do {
			// Cancelling this task cancels both children; the connection child's
			// handler closes the channel, so no outer handler is needed.
			try await withThrowingTaskGroup(of: Bool.self) { tasks in
				defer { tasks.cancelAll() }
				tasks.addTask {
					try await withTaskCancellationHandler {
						try await handle(node: node, establishment: establishment, clock: clock)
					} onCancel: {
						connection.channel.close(promise: nil)
					}
					return true
				}
				tasks.addTask {
					try await clock.sleep(until: handshakeDeadline, tolerance: nil)
					switch await establishment.phase {
					case .connected:
						return false
					case .handshake:
						throw ProxyConnectionError.timedOut
					case .dialing(let dialDeadline):
						try await clock.sleep(until: dialDeadline, tolerance: nil)
						if await !(establishment.connected) { throw ProxyConnectionError.timedOut }
						return false
					}
				}
				while let finished = try await tasks.next() {
					if finished { break }
				}
			}
		} catch {
			connection.channel.close(promise: nil)
			throw (error as? ProxyConnectionError) ?? .transport(error)
		}
	}

	private func handle<C: Clock<Duration>>(
		node: TailscaleNode,
		establishment: ProxyEstablishment<C.Instant>,
		clock: C
	) async throws(any Error) {
		try await connection.executeThenClose { inbound, outbound in
			let input = ProxyInput(inbound)
			let destination = try await handshake(input: input, output: outbound)
			await establishment.beginDial(deadline: clock.now.advanced(by: dialTimeout))
			do {
				try await node.withTCPConnection(to: destination.host, port: destination.port) { stream in
					try await stream.setNoDelay(true)
					await establishment.complete()
					try await write(output: outbound, bytes: successReply(local: stream.localEndpoint))
					try await forward(input: input, output: outbound, stream: stream, clock: clock)
				}
			} catch {
				if await !(establishment.connected) {
					// Preserve the dial failure even if the client disappeared while dialing.
					do {
						try await write(output: outbound, bytes: protocolKind.failureReply())
					} catch { /* The service owner receives the original connection error below. */  }
				}
				throw error
			}
		}
	}

	private func handshake(
		input: ProxyInput,
		output: NIOAsyncChannelOutboundWriter<ByteBuffer>
	) async throws(any Error) -> ProxyDestination {
		while let message = try await input.next() {
			switch message {
			case .reply(let reply): try await write(output: output, bytes: reply)
			case .reject(let reply):
				try await write(output: output, bytes: reply)
				throw ProxyConnectionError.rejected
			case .connect(let destination): return destination
			// The managed proxy's decoder never decodes UDP ASSOCIATE.
			case .bytes, .associate: throw ProxyConnectionError.rejected
			}
		}
		throw ProxyConnectionError.truncatedHandshake
	}

	private func write(
		output: NIOAsyncChannelOutboundWriter<ByteBuffer>,
		bytes: ByteBuffer
	) async throws(any Error) {
		try await withTaskCancellationHandler {
			try await output.write(bytes)
			// Wait for actual socket write completion, bounding each producer to
			// one chunk even when the OS peer stops reading.
			try await connection.channel.writeAndFlush(ByteBuffer()).get()
		} onCancel: {
			connection.channel.close(promise: nil)
		}
	}

	private func successReply(local: SocketEndpoint) -> ByteBuffer {
		if protocolKind == .httpConnect { return ByteBuffer(string: "HTTP/1.1 200 Connection Established\r\n\r\n") }
		return SOCKSReply.success(bound: local)
	}

	private func forward(
		input: ProxyInput,
		output: NIOAsyncChannelOutboundWriter<ByteBuffer>,
		stream: borrowing TCPStream,
		clock: some Clock<Duration>
	) async throws(any Error) {
		let sender = stream.sender
		let receiver = stream.receiver
		try await ProxyTransfer(drainTimeout: handshakeTimeout).run(clock: clock) {
			while let message = try await input.next() {
				guard case .bytes(let buffer) = message else { throw ProxyConnectionError.rejected }
				do {
					try await sender.writeAll(buffer)
				} catch {
					throw ProxyPumpFailure.destination(error)
				}
			}
			do {
				try await sender.finishSending()
			} catch {
				throw ProxyPumpFailure.destination(error)
			}
		} download: {
			while let bytes = try await receiver.receiveByteBuffer(maximumLength: 16_384) {
				do {
					try await write(output: output, bytes: bytes)
				} catch {
					throw ProxyPumpFailure.destination(error)
				}
			}
			do {
				try await connection.channel.close(mode: .output).get()
			} catch {
				throw ProxyPumpFailure.destination(error)
			}
		}
	}
}
