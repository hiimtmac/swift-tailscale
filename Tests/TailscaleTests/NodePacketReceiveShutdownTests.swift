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
import TunnelIO

@testable import Dataplane
@testable import Tailscale

@Suite("Packet receive shutdown signals", .timeLimit(.minutes(1)))
struct NodePacketReceiveShutdownTests {
	@Test(
		"A late relay read preserves peer-stop identity for the node owner",
		arguments: [false, true],
		[false, true]
	)
	func stoppedPeers(
		stopping: Bool,
		cancelled: Bool
	) async throws(any Error) {
		let clock = NodeShutdownClock()
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext { try UDPDriver.wrap(channel) }
		let peers = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: .init(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		// This is the exact transition in the peer runner's shutdown defer.
		// A relay callback can already be in flight when it occurs.
		await peers.shutdown()
		let stun = STUNRuntime(clock: clock, control: ControlLifecycle(request: MapRequest()), transport: .init(1))
		let io = NodePacketIO(
			peers: peers,
			stack: UserspaceStack(),
			relays: MultiDERP(clock: clock),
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
		let node = try TailscaleNode()
		let cleanup = NodeShutdownGate()
		let expected: NodeError? = stopping || cancelled ? nil : .serviceEnded(.forwarding)
		try await withThrowingTaskGroup(of: Void.self) { services async throws(any Error) in
			defer { services.cancelAll() }
			services.addTask {
				do throws(NodeError) {
					try await node.runUntilShutdown(cleanup: cleanup)
					#expect(expected == nil)
				} catch {
					#expect(error == expected)
				}
			}
			_ = try await node.authorization()
			if stopping {
				services.addTask { await node.shutdown() }
				while await node.pendingShutdownCount != 1 { await Task.yield() }
			}
			let packet = DERPDatagram(peer: NodePrivateKey().publicKey, payload: ByteBuffer(bytes: [1]))
			await withTaskGroup(of: Void.self) { receivers in
				if cancelled { receivers.cancelAll() }
				receivers.addTask {
					await io.receiveRelay([packet], transport: .init(2)) { failure in
						await node.packetFailed(failure, in: .forwarding)
					}
				}
			}
			#expect(await node.state.failure == expected)
			await cleanup.open()
			if !stopping { await node.shutdown() }
			try await services.waitForAll()
		}
		#expect(await node.state.failure == expected)
		try await channel.close()
	}
}
