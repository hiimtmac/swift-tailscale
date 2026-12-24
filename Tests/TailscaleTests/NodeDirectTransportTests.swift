// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
import Dataplane
@testable import DataplaneNative
import Disco
import Keys
import NIOCore
import NIOEmbedded
import Testing
import Transport
import TunnelIO

@testable import Tailscale

// Swift supervision regression: ts_runtime::direct at the selected reference
// has no unit tests for simultaneous family failures.
@Suite("Direct transport child supervision", .timeLimit(.minutes(1)))
struct NodeDirectTransportTests {
	@Test("Both failing socket families reach the node owner")
	func bothFamilies() async throws {
		let first = NIOAsyncTestingChannel()
		let second = NIOAsyncTestingChannel()
		try await second.testingEventLoop.executeInContext {
			try second.pipeline.syncOperations.addHandler(FailedDirectClose())
		}
		let socket4 = try await first.testingEventLoop.executeInContext {
			try UDPDriver.wrap(first)
		}
		let socket6 = try await second.testingEventLoop.executeInContext {
			try UDPDriver.wrap(second)
		}
		let clock = NodeShutdownClock()
		let peers = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: .init(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		let stun = STUNRuntime(clock: clock, control: ControlLifecycle(request: MapRequest()), transport: .init(1))
		let transport = NodeDirectTransport(
			socket4: socket4,
			socket6: socket6,
			clock: clock,
			peers: peers,
			stun: stun,
			control: ControlLifecycle(request: MapRequest()),
			mapsPorts: false,
			unixTime: { .zero }
		)
		let node = try TailscaleNode()
		let ordinary = NodeError.serviceEnded(.direct)
		let failedClose = NodeError.cleanup(primary: ordinary, failures: [.udpSystem(5)])
		do throws(NodeError) {
			try await node.run { owner throws(NodeError) in
				try await transport.run(node: owner) { _ in }
			}
			Issue.record("Both socket failures were lost")
		} catch {
			#expect(
				error == .cleanup(primary: ordinary, failures: [failedClose])
					|| error == .cleanup(primary: failedClose, failures: [ordinary])
			)
			#expect(await node.state.failure == error)
		}
		#expect(await clock.pendingSleepCount == 0)
		#expect(!first.isActive && !second.isActive)
	}
}

private final class FailedDirectClose: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram

	func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		context.close(mode: mode, promise: nil)
		promise?.fail(IOError(errnoCode: 5, reason: "synthetic close failure"))
	}
}
