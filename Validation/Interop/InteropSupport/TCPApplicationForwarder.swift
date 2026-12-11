// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Test-only application adapter: actual curl/iperf connections terminate in the
// userspace stack, then their bytes pass to an isolated Linux application server.
import BART
import Netstack
import NIOCore
import NIOPosix
import Tunnel

actor TCPInteropReadiness {
	var count = 0

	func listening() {
		count += 1
	}
}

enum TCPApplicationForwarder {
	static func listen(
		stack: UserspaceStack,
		address: IPAddress,
		port: UInt16,
		readiness: TCPInteropReadiness
	) async throws(NetstackError) {
		try await stack.withTCPListener(at: .init(address: address, port: port)) {
			listener throws(NetstackError) in
			await readiness.listening()
			let acceptor = listener.acceptor
			do {
				try await withThrowingTaskGroup(of: Void.self) { group in
					// Bounded concurrency includes iperf's control and parallel data streams.
					for _ in 0..<4 {
						group.addTask {
							while !Task.isCancelled {
								try await acceptor.withConnection { stream throws(NetstackError) in
									try await forward(stream, port: Int(port))
								}
							}
						}
					}
					try await group.waitForAll()
				}
			} catch let error as NetstackError {
				throw error
			} catch {
				print("TCP accept failed: \(error)")
				throw .closed
			}
		}
	}

	static func forward(
		_ stream: borrowing TCPStream,
		port: Int
	) async throws(NetstackError) {
		do {
			let socket = try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
				.channelOption(ChannelOptions.allowRemoteHalfClosure, value: true)
				.connect(host: "127.0.0.1", port: port) { channel in
					channel.eventLoop.makeCompletedFuture {
						try NIOAsyncChannel<ByteBuffer, ByteBuffer>(
							wrappingChannelSynchronously: channel,
							configuration: .init(isOutboundHalfClosureEnabled: true)
						)
					}
				}
			let sender = stream.sender
			try await socket.executeThenClose { input, output in
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask {
						for try await bytes in input {
							var pending = Packet(bytes.readableBytesUInt8Span)
							while pending.count > 0 {
								let count = try await sender.send(pending)
								pending.removeFirst(count)
							}
						}
						try await sender.finishSending()
					}
					while let bytes = try await stream.receive() {
						var buffer = ByteBuffer()
						buffer.writeBytes(bytes.bytes.bytes)
						try await output.write(buffer)
					}
					output.finish()
					try await group.waitForAll()
				}
			}
		} catch let error as NetstackError {
			throw error
		} catch {
			print("TCP application forwarding failed: \(error)")
			throw .closed
		}
	}
}
