// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import DataplaneNative
import Keys
import Testing
import Transport

@testable import Control
@testable import Dataplane

private enum RuntimeTestClockError: Error { case unavailable }
private struct BrokenPeerClock: Clock {
	typealias Instant = DataplaneClock.Instant
	var now: Instant { Instant(offset: .zero) }
	var minimumResolution: Duration { .nanoseconds(1) }

	func sleep(
		until deadline: Instant,
		tolerance: Duration?
	) async throws(RuntimeTestClockError) {
		throw .unavailable
	}
}

@Suite("Peer runtime failure cleanup")
struct PeerRuntimeFailureTests {
	@Test("Clock failure surfaces as a typed error and clears runtime state")
	func clockFailure() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: BrokenPeerClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var node = try Control::Node.peerNode(2)
		node.addresses = try [IPPrefixText("100.0.0.2/32")]
		node.allowedIps = nil
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		await runtime.updateDERPTransports([1: UnderlayTransportID(1)])
		_ = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
		do throws(PeerRuntimeError) {
			try await runtime.run(unixTime: { .zero }, send: { _ in })
			Issue.record("Expected injected clock failure")
		} catch {
			if case .clock(let cause) = error {
				#expect(cause is RuntimeTestClockError)
			} else {
				Issue.record("Unexpected \(error)")
			}
		}
		#expect(await runtime.peerCount == 0)
		#expect(await runtime.activePeers.isEmpty)
		#expect(await runtime.peer(by: .controlID(2)) == nil)
		do throws(PeerRuntimeError) {
			_ = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
			Issue.record("Stopped runtime accepted traffic")
		} catch {
			if case .stopped = error {} else { Issue.record("Unexpected \(error)") }
		}
	}
}
