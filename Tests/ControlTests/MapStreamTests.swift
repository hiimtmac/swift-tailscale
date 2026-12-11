// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import NIOCore
import NIOEmbedded
import NIOHTTP1
import Testing

@testable import Control

@Suite("Control map stream delivery")
struct MapStreamTests {
	actor Consumer {
		var responses: [MapResponse] = []
		var snapshots: [NetmapSnapshot] = []

		func accept(
			_ response: MapResponse,
			_ snapshot: NetmapSnapshot
		) -> Bool {
			responses.append(response)
			snapshots.append(snapshot)
			return true
		}
	}

	@Test("Fragmented HTTP bodies deliver ordered full, delta, keepalive and removal snapshots")
	func delivery() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await makeSocket(channel)
		var wire = ByteBuffer()
		for text in [
			#"{"Node":{"ID":1},"Peers":[{"ID":2}]}"#,
			#"{"PeersChangedPatch":[{"NodeID":2,"DERPRegion":42}]}"#,
			#"{"KeepAlive":true}"#, #"{"PeersRemoved":[2]}"#,
		] {
			wire.writeInteger(UInt32(text.utf8.count), endianness: .little)
			wire.writeString(text)
		}
		try await channel.writeInbound(
			HTTPClientResponsePart.head(HTTPResponseHead(version: .http2, status: .ok))
		)
		while let byte = wire.readInteger(as: UInt8.self) {
			try await channel.writeInbound(HTTPClientResponsePart.body(ByteBuffer(bytes: [byte])))
		}
		try await channel.writeInbound(HTTPClientResponsePart.end(nil))
		let consumer = Consumer()
		try await socket.executeThenClose { inbound, _ in
			try await ControlMapStream.read(inbound) { await consumer.accept($0, $1) }
		}
		let snapshots = await consumer.snapshots
		#expect(snapshots.count == 4)
		#expect(snapshots[0].peers[2]?.homeDerp == 0)
		#expect(snapshots[1].peers[2]?.homeDerp == 42)
		#expect(snapshots[2].peers[2]?.homeDerp == 42)
		#expect(snapshots[3].peers.isEmpty)
	}

	@Test(
		"Malformed framing, missing initial Node and failed HTTP never publish state",
		arguments: [0, 1, 2, 3]
	)
	func failures(kind: Int) async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await makeSocket(channel)
		try await channel.writeInbound(
			HTTPClientResponsePart.head(
				HTTPResponseHead(version: .http2, status: kind == 0 ? .forbidden : .ok)
			)
		)
		var bytes = ByteBuffer()
		if kind == 1 { bytes.writeBytes([1, 0]) }
		if kind == 2 {
			bytes.writeInteger(UInt32(2), endianness: .little)
			bytes.writeString("{}")
		}
		if kind == 3 {
			bytes.writeInteger(UInt32(1), endianness: .little)
			bytes.writeString("{")
		}
		try await channel.writeInbound(HTTPClientResponsePart.body(bytes))
		try await channel.writeInbound(HTTPClientResponsePart.end(nil))
		let expected: MapPollingError = [
			.httpStatus(403), .truncatedResponse, .missingInitialNode, .invalidResponse,
		][kind]
		let consumer = Consumer()
		_ = try await socket.executeThenClose { inbound, _ in
			await #expect(throws: expected) {
				try await ControlMapStream.read(inbound) { await consumer.accept($0, $1) }
			}
		}
		#expect(await consumer.snapshots.isEmpty)
	}

	@Test("A consumer can stop before the next coalesced message is decoded")
	func stop() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await makeSocket(channel)
		var bytes = ByteBuffer()
		let initial = #"{"Node":{}}"#
		bytes.writeInteger(UInt32(initial.utf8.count), endianness: .little)
		bytes.writeString(initial)
		bytes.writeBytes([0, 0, 0, 0])  // Invalid second frame must never be consumed.
		try await channel.writeInbound(
			HTTPClientResponsePart.head(HTTPResponseHead(version: .http2, status: .ok))
		)
		try await channel.writeInbound(HTTPClientResponsePart.body(bytes))
		try await socket.executeThenClose { inbound, _ in
			try await ControlMapStream.read(inbound) { _, snapshot in
				#expect(snapshot.node != nil)
				return false
			}
		}
		#expect(!channel.isActive)
	}

	@Test("Cancellation interrupts a stalled map body and closes the stream")
	func cancellation() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await makeSocket(channel)
		let ready = AsyncStream<Void>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				_ = try await socket.executeThenClose { inbound, _ in
					await #expect(throws: MapPollingError.cancelled) {
						try await ControlMapStream.read(inbound) { _, _ in
							ready.continuation.yield(())
							return true
						}
					}
				}
			}
			var bytes = ByteBuffer()
			let initial = #"{"Node":{}}"#
			bytes.writeInteger(UInt32(initial.utf8.count), endianness: .little)
			bytes.writeString(initial)
			try await channel.writeInbound(
				HTTPClientResponsePart.head(HTTPResponseHead(version: .http2, status: .ok))
			)
			try await channel.writeInbound(HTTPClientResponsePart.body(bytes))
			var events = ready.stream.makeAsyncIterator()
			_ = await events.next()
			group.cancelAll()
			try await group.waitForAll()
		}
		ready.continuation.finish()
		#expect(!channel.isActive)
	}

	private func makeSocket(
		_ channel: NIOAsyncTestingChannel
	) async throws -> NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart> {
		let socket = try await channel.testingEventLoop.executeInContext {
			try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
				wrappingChannelSynchronously: channel
			)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		return socket
	}
}
