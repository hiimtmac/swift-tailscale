// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import AsyncAlgorithms
import Keys
import NIOCore
import Testing
import Tunnel
import TunnelIO

@Suite("Tunnel structured UDP driver", .timeLimit(.minutes(1)))
struct UDPDriverTests {
	static func run(
		keyByte: UInt8,
		peerByte: UInt8,
		socket: UDPDriver.Socket,
		address: SocketAddress,
		commands: AsyncChannel<UDPCommand>,
		delivered: AsyncChannel<LocalPacket>,
		clock: TunnelManualClock
	) async throws {
		let key = try NodePrivateKey(bytes: .init(repeating: keyByte))
		let peer = try NodePrivateKey(bytes: .init(repeating: peerByte))
		var endpoint = Endpoint(key: key, clock: clock)
		endpoint.upsertPeer(PeerConfig(id: PeerID(1), key: peer.publicKey, psk: .init(repeating: 3)))
		try await UDPDriver.run(
			endpoint: endpoint,
			socket: socket,
			addresses: [PeerID(1): address],
			commands: commands,
			delivered: delivered,
			clock: clock,
			unixTime: { clock.now.offset }
		)
	}

	@Test("Two UDP sockets exchange authenticated packets and stop without background tasks")
	func exchange() async throws {
		let clock = TunnelManualClock()
		let a = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let b = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let addressA = try #require(a.channel.localAddress)
		let addressB = try #require(b.channel.localAddress)
		let commandsA = AsyncChannel<UDPCommand>()
		let commandsB = AsyncChannel<UDPCommand>()
		let localA = AsyncChannel<LocalPacket>()
		let localB = AsyncChannel<LocalPacket>()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try await Self.run(
					keyByte: 1,
					peerByte: 2,
					socket: a,
					address: addressB,
					commands: commandsA,
					delivered: localA,
					clock: clock
				)
			}
			group.addTask {
				try await Self.run(
					keyByte: 2,
					peerByte: 1,
					socket: b,
					address: addressA,
					commands: commandsB,
					delivered: localB,
					clock: clock
				)
			}
			group.addTask {
				await commandsA.send(.send(PeerID(1), ByteBuffer(string: "xyzzy")))
				var atB = localB.makeAsyncIterator()
				let first = await atB.next()
				#expect(first?.peer == PeerID(1))
				#expect(first?.bytes == ByteBuffer(string: "xyzzy"))
				await commandsB.send(.send(PeerID(1), ByteBuffer(string: "plover")))
				var atA = localA.makeAsyncIterator()
				let second = await atA.next()
				#expect(second?.bytes == ByteBuffer(string: "plover"))
				await commandsA.send(.stop)
				await commandsB.send(.stop)
			}
			try await group.waitForAll()
		}
		#expect(!a.channel.isActive && !b.channel.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("An injected deadline retries a lost UDP handshake; cancellation joins the sleeper")
	func retryAndCancel() async throws {
		let clock = TunnelManualClock()
		let socket = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let sink = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let address = try #require(sink.channel.localAddress)
		let commands = AsyncChannel<UDPCommand>()
		let delivered = AsyncChannel<LocalPacket>()
		try await sink.executeThenClose { inbound, _ in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					do {
						try await Self.run(
							keyByte: 1,
							peerByte: 2,
							socket: socket,
							address: address,
							commands: commands,
							delivered: delivered,
							clock: clock
						)
					} catch {
						if !Task.isCancelled { throw error }
					}
				}
				await commands.send(.send(PeerID(1), ByteBuffer(string: "lost")))
				var iterator = DatagramIterator(inbound)
				let first = try #require(try await iterator.next())
				#expect(first.data.readableBytes == 148)
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .milliseconds(5500))
				let second = try #require(try await iterator.next())
				#expect(second.data.readableBytes == 148)
				#expect(first.data != second.data)
				#expect(await clock.waitForSleepers(1))
				group.cancelAll()
				try await group.waitForAll()
			}
		}
		#expect(!socket.channel.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Finishing commands wakes an idle driver with no timer")
	func idleStop() async throws {
		let clock = TunnelManualClock()
		let socket = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let commands = AsyncChannel<UDPCommand>()
		let delivered = AsyncChannel<LocalPacket>()
		commands.finish()
		try await Self.run(
			keyByte: 1,
			peerByte: 2,
			socket: socket,
			address: SocketAddress(ipAddress: "127.0.0.1", port: 9),
			commands: commands,
			delivered: delivered,
			clock: clock
		)
		#expect(!socket.channel.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}
}
