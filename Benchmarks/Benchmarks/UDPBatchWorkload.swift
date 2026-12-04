// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import AsyncAlgorithms
import NIOCore
import TunnelIO

/// A fixed batch workload includes real socket I/O, checked bytes and joined cleanup.
enum UDPBatchWorkload {
	enum Failure: Error {
		case io
	}

	static func run() async throws(Failure) -> Int {
		do {
			let client = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
			let server = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
			guard let address = server.channel.localAddress else { throw Failure.io }
			let packet = UDPDriver.Datagram(remoteAddress: address, data: ByteBuffer(repeating: 0x42, count: 128))
			let batch = [UDPDriver.Datagram](repeating: packet, count: 16)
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
							var iterator = received.makeAsyncIterator()
							var count = 0
							for _ in 0..<16 {
								try await owner.send(contentsOf: batch)
								for _ in 0..<16 {
									guard let response = await iterator.next(), response.data == packet.data else {
										throw Failure.io
									}
									count += response.data.readableBytes
								}
							}
							return count
						}
						return try await tasks.next() ?? 0
					}
				}
				return try await group.next() ?? 0
			}
		} catch {
			// A failed exchange invalidates the entire benchmark invocation.
			throw .io
		}
	}
}
