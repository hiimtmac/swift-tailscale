// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior: wireguard-go device/timers.go newHandshake (reference difference W9).
import Compatibility
import Keys
import RuntimeSupport
import Testing

@testable import Tunnel

@Suite("Unanswered data handshake timer (W9)")
struct UnansweredDataTests {
	@Test("The timer arms once per unanswered stretch and clears on any reply")
	func timer() {
		let clock = CookieClock()
		var timer = UnansweredData(clock: clock)
		clock.advance(to: .seconds(2))
		timer.sentData()
		#expect(timer.nextDispatchRange?.start.offset == .seconds(17))
		#expect(timer.nextDispatchRange?.end.offset == .milliseconds(17_334))
		clock.advance(to: .seconds(10))
		timer.sentData()
		#expect(timer.nextDispatchRange?.start.offset == .seconds(17))
		let early = timer.takeDue(now: .seconds(10))
		#expect(!early)
		timer.receivedAuthenticated()
		#expect(timer.nextDispatchRange == nil)
		timer.sentData()
		clock.advance(to: .seconds(25))
		let due = timer.takeDue(now: .seconds(25))
		#expect(due)
		#expect(timer.nextDispatchRange == nil)
	}

	@Test("Data without a reply for 15 seconds starts a new handshake")
	func unansweredData() throws {
		var p = EndpointPair()
		// The queued packet goes out with the response at 2 s; B never replies.
		try p.establish()
		try p.eventA(16)
		#expect(p.aToB.isEmpty)
		try p.eventA(17)
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.recvB(17)
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		try p.recvA(18)
		try EndpointPair.shapes(p.aToB, [.transportData])
		try p.recvB(18)
		try p.sendA(19, [3])
		try p.recvB(19)
		#expect(p.localB == [EndpointPair.packet(3)])
	}

	@Test("A keepalive reply cancels the timer")
	func replyCancels() throws {
		var p = EndpointPair()
		try p.establish()
		try p.eventB(12)
		try EndpointPair.shapes(p.bToA, [.transportData])
		try p.recvA(12)
		try p.eventA(18)
		#expect(p.aToB.isEmpty)
	}

	@Test("Keepalives and handshake confirmations do not arm the timer")
	func keepalivesDoNotArm() throws {
		var p = EndpointPair()
		try p.establish()
		// B only answered with handshake messages and sends one keepalive.
		try p.eventB(12)
		try EndpointPair.shapes(p.bToA, [.transportData])
		p.bToA = []
		try p.eventB(40)
		#expect(p.bToA.isEmpty)
	}

	@Test("A peer that restarted without its sessions is reached again")
	func restartedPeer() throws {
		let clock = CookieClock()
		let ka = NodePrivateKey()
		let kb = NodePrivateKey()
		let psk = InlineArray<32, UInt8>(repeating: 11)
		let aKey = ka.publicKey
		let bKey = kb.publicKey
		var a = Endpoint(key: ka, clock: clock)
		var b = Endpoint(key: kb.clone(), clock: clock)
		a.upsertPeer(PeerConfig(id: PeerID(1), key: bKey, psk: psk))
		b.upsertPeer(PeerConfig(id: PeerID(1), key: aKey, psk: psk))

		func wire(_ output: consuming EndpointOutput) -> [[UInt8]] {
			var packets: [[UInt8]] = []
			for index in 0..<output.toPeers.count {
				packets.append(EndpointPair.snapshot(output.toPeers[index].packet))
			}
			return packets
		}
		func local(_ output: consuming EndpointOutput) -> [[UInt8]] {
			var packets: [[UInt8]] = []
			for index in 0..<output.toLocal.count {
				packets.append(EndpointPair.snapshot(output.toLocal[index].packet))
			}
			return packets
		}
		func data(_ value: UInt8) -> UniqueArray<Packet> {
			EndpointPair.packets([EndpointPair.packet(value)])
		}

		let initiation = wire(a.send(to: PeerID(1), packets: data(1), unixTime: .seconds(0)))
		let response = wire(b.receive(EndpointPair.packets(initiation), unixTime: .seconds(0)))
		let first = wire(a.receive(EndpointPair.packets(response), unixTime: .seconds(0)))
		#expect(local(b.receive(EndpointPair.packets(first), unixTime: .seconds(0))) == [EndpointPair.packet(1)])

		// B restarts with the same key and no sessions, like a server reloading its
		// saved identity. A's session still looks usable to A.
		var restarted = Endpoint(key: kb, clock: clock)
		restarted.upsertPeer(PeerConfig(id: PeerID(1), key: aKey, psk: psk))
		clock.advance(to: .seconds(5))
		let stale = wire(a.send(to: PeerID(1), packets: data(2), unixTime: .seconds(5)))
		try EndpointPair.shapes(stale, [.transportData])
		#expect(wire(restarted.receive(EndpointPair.packets(stale), unixTime: .seconds(5))).isEmpty)

		// Without W9 A would keep this session until its 120-second rekey.
		clock.advance(to: .seconds(15))
		let retry = wire(a.dispatchEvents(unixTime: .seconds(15)))
		try EndpointPair.shapes(retry, [.handshakeInitiation])
		let answer = wire(restarted.receive(EndpointPair.packets(retry), unixTime: .seconds(15)))
		try EndpointPair.shapes(answer, [.handshakeResponse])
		let confirmation = wire(a.receive(EndpointPair.packets(answer), unixTime: .seconds(15)))
		try EndpointPair.shapes(confirmation, [.transportData])
		_ = restarted.receive(EndpointPair.packets(confirmation), unixTime: .seconds(15))
		let resumed = wire(a.send(to: PeerID(1), packets: data(3), unixTime: .seconds(16)))
		#expect(
			local(restarted.receive(EndpointPair.packets(resumed), unixTime: .seconds(16))) == [EndpointPair.packet(3)]
		)
	}
}
