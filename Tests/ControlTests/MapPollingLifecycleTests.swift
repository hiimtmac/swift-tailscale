// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
import Keys
import NIOCore
import NIOPosix
import Testing

@Suite("Map polling setup lifecycle")
struct MapPollingLifecycleTests {
	@Test("Injected deadline and cancellation close stalled setup", arguments: [false, true])
	func stalledSetup(cancel: Bool) async throws {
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
					let disco = DiscoPrivateKey()
					let config = RegistrationConfiguration(controlURL: "https://localhost:\(port)/")
					await #expect(throws: cancel ? MapPollingError.cancelled : .connection(.timedOut)) {
						try await ControlMapPolling.poll(
							to: address,
							configuration: config,
							machineKey: machine,
							request: ControlMapPolling.request(
								configuration: config,
								nodeKey: node.publicKey,
								discoKey: disco.publicKey
							),
							clock: clock,
							timeout: .seconds(5)
						) { _, _ in
							Issue.record("Stalled TLS must not publish a map")
							return false
						}
					}
				}
				var peers = inbound.makeAsyncIterator()
				let peer = try #require(try await peers.next())
				try await peer.executeThenClose { input, _ async throws in
					var bytes = input.makeAsyncIterator()
					#expect(try await bytes.next() != nil)
					#expect(await clock.waitForSleepers(1))
					if cancel { group.cancelAll() } else { await clock.advance(by: .seconds(5)) }
					#expect(try await bytes.next() == nil)
				}
				try await group.waitForAll()
			}
		}
		#expect(await clock.pendingSleepCount == 0)
	}
}
