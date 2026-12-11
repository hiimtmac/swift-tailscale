// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Keys
import NIOCore
import NIOPosix
import Testing

@Suite("Registration deadline and cancellation")
struct RegistrationLifecycleTests {
	@Test("Deadline and cancellation close stalled TLS key discovery", arguments: [false, true])
	func stalledTLS(cancel: Bool) async throws {
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		let port = try #require(address.port)
		let clock = ControlManualClock()
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let machine = MachinePrivateKey()
					let node = NodePrivateKey()
					let lock = NetworkLockPrivateKey()
					await #expect(throws: cancel ? RegistrationError.cancelled : .timedOut) {
						try await ControlRegistration.register(
							to: address,
							configuration: RegistrationConfiguration(controlURL: "http://localhost:\(port)/"),
							machineKey: machine,
							nodeKey: node.publicKey,
							networkLockKey: lock.publicKey,
							clock: clock,
							timeout: .seconds(5)
						)
					}
				}
				var peers = inbound.makeAsyncIterator()
				let peer = try #require(try await peers.next())
				try await peer.executeThenClose { input, _ async throws in
					var bytes = input.makeAsyncIterator()
					#expect(try await bytes.next() != nil)  // HTTPS is forced even for an http control URL.
					#expect(await clock.waitForSleepers(1))
					if cancel { group.cancelAll() } else { await clock.advance(by: .seconds(5)) }
					#expect(try await bytes.next() == nil)
				}
				try await group.waitForAll()
			}
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("An IP URL must match the resolved address used for certificate verification")
	func mismatchedIPIdentity() async throws {
		let machine = MachinePrivateKey()
		let node = NodePrivateKey()
		let lock = NetworkLockPrivateKey()
		await #expect(throws: RegistrationError.invalidURL) {
			try await ControlRegistration.register(
				to: SocketAddress(ipAddress: "127.0.0.1", port: 443),
				configuration: RegistrationConfiguration(controlURL: "https://127.0.0.2/"),
				machineKey: machine,
				nodeKey: node.publicKey,
				networkLockKey: lock.publicKey,
				clock: ContinuousClock()
			)
		}
	}

	@Test("Already-cancelled callers never start key discovery")
	func alreadyCancelled() async throws {
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.cancelAll()
			group.addTask {
				let machine = MachinePrivateKey()
				let node = NodePrivateKey()
				let lock = NetworkLockPrivateKey()
				await #expect(throws: RegistrationError.cancelled) {
					try await ControlRegistration.register(
						to: SocketAddress(ipAddress: "127.0.0.1", port: 443),
						configuration: RegistrationConfiguration(),
						machineKey: machine,
						nodeKey: node.publicKey,
						networkLockKey: lock.publicKey,
						clock: ContinuousClock()
					)
				}
			}
			try await group.waitForAll()
		}
	}
}
