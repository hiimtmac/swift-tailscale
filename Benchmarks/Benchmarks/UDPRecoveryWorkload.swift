// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import AsyncAlgorithms
import NIOCore
import TunnelIO

/// Real loopback I/O, including NIO backpressure, actor hops and write promises.
/// The raw control retains the previous socket lifetime and workload shape.
enum UDPRecoveryWorkload {
	enum Failure: Error {
		case io
	}

	static func run(recovering: Bool) async throws(Failure) -> Int {
		do {
			let client = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
			let server = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
			guard let address = server.channel.localAddress else { throw Failure.io }
			let packet = UDPDriver.Datagram(remoteAddress: address, data: ByteBuffer(repeating: 0x42, count: 128))
			return try await withThrowingTaskGroup(of: Int.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					try await server.executeThenClose { input, output in
						for try await batch in input { for packet in batch { try await output.write(packet) } }
					}
					return 0
				}
				group.addTask {
					let received = AsyncChannel<UDPDriver.Datagram>()
					defer { received.finish() }
					if recovering {
						let owner = RecoveringUDPSocket(socket: client, clock: ContinuousClock())
						return try await withThrowingTaskGroup(of: Int.self) { tasks in
							defer { tasks.cancelAll() }
							tasks.addTask {
								do {
									try await owner.run { await received.send($0) }
								} catch UDPRecoveryError.cancelled {}
								return 0
							}
							tasks.addTask {
								try await exchange(packet: packet, received: received) {
									packet throws(UDPRecoveryError) in
									try await owner.send(packet)
								}
							}
							return try await tasks.next() ?? 0
						}
					}
					return try await client.executeThenClose { input, output in
						try await withThrowingTaskGroup(of: Int.self) { tasks in
							defer { tasks.cancelAll() }
							tasks.addTask {
								for try await batch in input { for packet in batch { await received.send(packet) } }
								return 0
							}
							tasks.addTask {
								try await exchange(packet: packet, received: received) {
									packet throws(UDPRecoveryError) in
									do {
										try await output.write(packet)
									} catch {
										throw .io(String(describing: error))
									}
								}
							}
							return try await tasks.next() ?? 0
						}
					}
				}
				return try await group.next() ?? 0
			}
		} catch {
			throw .io
		}
	}

	private static func exchange(
		packet: UDPDriver.Datagram,
		received: AsyncChannel<UDPDriver.Datagram>,
		send: @Sendable (UDPDriver.Datagram) async throws(UDPRecoveryError) -> Void
	) async throws(UDPRecoveryError) -> Int {
		var iterator = received.makeAsyncIterator()
		var count = 0
		for _ in 0..<256 {
			try await send(packet)
			guard let response = await iterator.next(), response.data == packet.data else { throw .closed }
			count += response.data.readableBytes
		}
		return count
	}
}
