// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Testing
import TunnelIO

@Suite("UDP receive capacity", .timeLimit(.minutes(1)))
struct UDPReadCapacityTests {
	@Test("Full-size datagrams and a burst retain boundaries and bytes", arguments: ["127.0.0.1", "::1"])
	func capacity(_ host: String) async throws {
		let server = try await UDPDriver.bind(host: host, port: 0)
		let client = try await UDPDriver.bind(host: host, port: 0)
		let address = try #require(server.channel.localAddress)
		let lengths = [1, 128, 8192, 65507] + [Int](repeating: 256, count: 32)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await server.executeThenClose { input, output in
					var iterator = DatagramIterator(input)
					for (index, length) in lengths.enumerated() {
						let packet = try #require(try await iterator.next())
						#expect(packet.data == ByteBuffer(repeating: UInt8(index), count: length))
						try await output.write(packet)
					}
				}
			}
			group.addTask {
				try await client.executeThenClose { input, output in
					var iterator = DatagramIterator(input)
					// Exchange large datagrams individually so this capacity check
					// cannot overflow the kernel's receive queue with a large burst.
					for index in 0..<4 {
						let bytes = ByteBuffer(repeating: UInt8(index), count: lengths[index])
						try await output.write(.init(remoteAddress: address, data: bytes))
						let response = try #require(try await iterator.next())
						#expect(response.data == bytes)
					}
					let burst = (4..<lengths.count).map { index in
						UDPDriver.Datagram(
							remoteAddress: address,
							data: ByteBuffer(repeating: UInt8(index), count: lengths[index])
						)
					}
					try await output.write(contentsOf: burst)
					for expected in burst {
						let response = try #require(try await iterator.next())
						#expect(response.data == expected.data)
					}
				}
			}
			try await group.waitForAll()
		}
		#expect(!server.channel.isActive && !client.channel.isActive)
	}
}
