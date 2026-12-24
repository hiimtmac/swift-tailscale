// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
@testable import DataplaneNative
import Keys
import Netstack
import NIOCore
import NIOEmbedded
import Testing
import Transport
import Tunnel
import TunnelIO

@testable import Dataplane
@testable import Tailscale

@Suite("Relay packet shutdown ownership", .timeLimit(.minutes(1)))
struct NodeRelayShutdownTests {
	@Test(
		"A cancelled sender observes cancellation after relay shutdown; independent senders observe stopped",
		arguments: [false, true],
		[1, 2]
	)
	func stoppedRelay(cancelled: Bool, packetCount: Int) async throws(any Error) {
		let clock = NodeShutdownClock()
		let relays = MultiDERP(clock: clock)
		// Join actual manager cancellation before sending, fixing the ordering
		// that the encrypted bridge proof exposed during node shutdown.
		await withTaskGroup(of: Void.self) { manager in
			manager.cancelAll()
			manager.addTask {
				await #expect(throws: MultiDERPError.cancelled) {
					try await relays.run(connect: { _ in })
				}
			}
		}
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext { try UDPDriver.wrap(channel) }
		let peers = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: .init(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		let stun = STUNRuntime(clock: clock, control: ControlLifecycle(request: MapRequest()), transport: .init(1))
		let io = NodePacketIO(
			peers: peers,
			stack: UserspaceStack(),
			relays: relays,
			direct: NodeDirectTransport(
				socket4: socket,
				socket6: nil,
				clock: clock,
				peers: peers,
				stun: stun,
				control: ControlLifecycle(request: MapRequest()),
				mapsPorts: false,
				unixTime: { .zero }
			),
			unixTime: { .zero }
		)
		let key = NodePrivateKey().publicKey
		await withTaskGroup(of: Void.self) { senders in
			if cancelled { senders.cancelAll() }
			senders.addTask {
				var packets = PacketBatches<UnderlayDestination<DiscoAddress>>()
				for _ in 0..<packetCount {
					packets.append(Packet([UInt8(1)].span), to: .init(transport: .init(2), endpoint: .relay(key)))
				}
				do throws(NodeError) {
					try await io.send(packets)
					Issue.record("Stopped relay accepted a packet")
				} catch {
					#expect(error == (cancelled ? .cancelled : .serviceEnded(.relay)))
				}
			}
		}
		try await channel.close()
	}
}
