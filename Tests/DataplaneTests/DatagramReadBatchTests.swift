// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Testing
import TunnelIO

@Suite("Direct UDP read-cycle batches", .timeLimit(.minutes(1)))
struct DatagramReadBatchTests {
	private static let address = try! SocketAddress(ipAddress: "192.0.2.1", port: 41641)

	private static func datagram(_ index: Int) -> UDPDriver.Datagram {
		.init(remoteAddress: address, data: ByteBuffer(string: "packet \(index)"))
	}

	private static func texts(_ batch: [UDPDriver.Datagram]?) -> [String] {
		(batch ?? []).map { String(buffer: $0.data) }
	}

	@Test("Each read cycle becomes one ordered batch")
	func readCycles() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext { try UDPDriver.wrap(channel) }
		try await socket.executeThenClose { inbound, _ in
			var batches = inbound.makeAsyncIterator()
			try await channel.testingEventLoop.executeInContext {
				for index in 0..<3 { channel.pipeline.fireChannelRead(Self.datagram(index)) }
				channel.pipeline.fireChannelReadComplete()
				channel.pipeline.fireChannelRead(Self.datagram(3))
				channel.pipeline.fireChannelReadComplete()
				// An empty read cycle publishes nothing.
				channel.pipeline.fireChannelReadComplete()
			}
			#expect(try await Self.texts(batches.next()) == ["packet 0", "packet 1", "packet 2"])
			#expect(try await Self.texts(batches.next()) == ["packet 3"])
		}
	}

	@Test("A GRO aggregate splits into its original datagrams")
	func receiveOffloadSplit() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext { try UDPDriver.wrap(channel) }
		try await socket.executeThenClose { inbound, _ in
			var batches = inbound.makeAsyncIterator()
			try await channel.testingEventLoop.executeInContext {
				let metadata = AddressedEnvelope<ByteBuffer>.Metadata(
					ecnState: .transportNotCapable,
					packetInfo: nil,
					segmentSize: 3
				)
				channel.pipeline.fireChannelRead(
					UDPDriver.Datagram(
						remoteAddress: Self.address,
						data: ByteBuffer(string: "abcdefgh"),
						metadata: metadata
					)
				)
				channel.pipeline.fireChannelRead(Self.datagram(9))
				channel.pipeline.fireChannelReadComplete()
			}
			let batch = try #require(try await batches.next())
			#expect(Self.texts(batch) == ["abc", "def", "gh", "packet 9"])
			#expect(batch.allSatisfy { $0.remoteAddress == Self.address && $0.metadata == nil })
		}
	}

	@Test("Datagrams read before an error or closure are delivered first")
	func flushBeforeErrorAndClose() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext { try UDPDriver.wrap(channel) }
		try await socket.executeThenClose { inbound, _ in
			var batches = inbound.makeAsyncIterator()
			try await channel.testingEventLoop.executeInContext {
				channel.pipeline.fireChannelRead(Self.datagram(0))
				channel.pipeline.fireErrorCaught(ChannelError.ioOnClosedChannel)
			}
			#expect(try await Self.texts(batches.next()) == ["packet 0"])
			await #expect(throws: ChannelError.self) { _ = try await batches.next() }
		}
		let second = NIOAsyncTestingChannel()
		let closing = try await second.testingEventLoop.executeInContext { try UDPDriver.wrap(second) }
		try await closing.executeThenClose { inbound, _ in
			var batches = inbound.makeAsyncIterator()
			try await second.testingEventLoop.executeInContext {
				second.pipeline.fireChannelRead(Self.datagram(1))
				second.pipeline.fireChannelInactive()
			}
			#expect(try await Self.texts(batches.next()) == ["packet 1"])
			#expect(try await batches.next() == nil)
		}
	}
}
