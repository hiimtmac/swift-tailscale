// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior of ts_dataplane::DataPlane at b44db0da2dc2 (no upstream activity unit tests).
import RuntimeSupport
import Testing
import Transport

@testable import Dataplane

@Suite("Dataplane peer activity")
struct PeerActivityTests {
	@Test("45-second expiry runs only on scheduled GC; refresh and removal update membership")
	func expiration() {
		let clock = DataplaneClock()
		var activity = PeerActivity(clock: clock)
		let peer = PeerID(1)
		activity.record(peer)
		#expect(activity.peers == [peer])
		#expect(activity.nextDispatchRange?.start.offset == .milliseconds(7500))
		#expect(activity.nextDispatchRange?.end.offset == .milliseconds(12500))
		clock.advance(to: .seconds(44))
		activity.dispatch()
		#expect(activity.peers == [peer])
		clock.advance(to: .seconds(45))
		activity.dispatch()
		#expect(activity.peers == [peer])
		clock.advance(to: .seconds(54))
		activity.dispatch()
		#expect(activity.peers.isEmpty)
		#expect(activity.nextDispatchRange == nil)
		activity.record(peer)
		clock.advance(to: .seconds(99))
		activity.record(peer)
		activity.dispatch()
		#expect(activity.peers == [peer])
		activity.remove(peer)
		#expect(activity.peers.isEmpty && activity.nextDispatchRange == nil)
	}

	@Test("A due collection removes activity at exactly 45 seconds", arguments: [44, 45])
	func boundary(seconds: Int) {
		let clock = DataplaneClock()
		var activity = PeerActivity(clock: clock)
		let peer = PeerID(1)
		activity.record(peer)
		let revision = activity.revision
		activity.record(peer)
		#expect(activity.revision == revision)
		clock.advance(to: .seconds(seconds))
		activity.dispatch()
		#expect(activity.peers.isEmpty == (seconds == 45))
	}

	@Test("Inbound plaintext alone does not refresh activity; tunnel replies do")
	func traffic() throws {
		var pair = try DataplanePair()
		try pair.allow()
		_ = try pair.exchange([udpPacket()])
		#expect(pair.a.activity.peers == [PeerID(1)])
		#expect(pair.b.activity.peers == [PeerID(1)])
		pair.b.activity.remove(PeerID(1))
		var outbound = pair.a.processOutbound(packets([udpPacket()]), unixTime: .seconds(5))
		_ = pair.b.processInbound(
			DataplanePair.flatten(exchange(&outbound.toPeers, with: .init())),
			from: pair.origin,
			unixTime: .seconds(6)
		)
		#expect(pair.b.activity.peers.isEmpty)
	}
}
