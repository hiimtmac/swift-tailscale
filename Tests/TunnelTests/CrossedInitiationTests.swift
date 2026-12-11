// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// W11: wireguard-go keeps its retransmit timer, with jitter, until a handshake
// completes (device/timers.go timersHandshakeInitiated/timersHandshakeComplete)
// and rate-limits initiations to one per RekeyTimeout since the last one sent
// (device/send.go SendHandshakeInitiation). tailscale-rs v0.7.1 stalls instead.
import Compatibility
import Keys
import Testing

@testable import Tunnel

/// Two endpoints joined by a link with a fixed one-way delay, stepped in
/// milliseconds on a shared manual clock.
private struct DelayedLink: ~Copyable {
	var pair = EndpointPair()
	let delay: Int
	var now = 0
	/// (arrival time, bytes) in send order.
	var toA: [(Int, [UInt8])] = []
	var toB: [(Int, [UInt8])] = []
	var deliveredA: [[UInt8]] = []
	var deliveredB: [[UInt8]] = []

	init(delayMilliseconds: Int) {
		delay = delayMilliseconds
	}

	private mutating func capture(_ output: consuming EndpointOutput, fromA: Bool) {
		var wire: [[UInt8]] = []
		var local: [[UInt8]] = []
		EndpointPair.collect(output, wire: &wire, local: &local)
		for bytes in wire {
			if fromA { toB.append((now + delay, bytes)) } else { toA.append((now + delay, bytes)) }
		}
		if fromA { deliveredA += local } else { deliveredB += local }
	}

	mutating func advance(to milliseconds: Int) {
		now = milliseconds
		pair.clock.advance(to: .milliseconds(milliseconds))
	}

	mutating func send(fromA: Bool, _ value: UInt8) {
		let packets = EndpointPair.packets([EndpointPair.packet(value)])
		if fromA {
			capture(pair.a.send(to: PeerID(1), packets: packets, unixTime: .milliseconds(now)), fromA: true)
		} else {
			capture(pair.b.send(to: PeerID(1), packets: packets, unixTime: .milliseconds(now)), fromA: false)
		}
	}

	/// Deliver what has arrived, then run both endpoints' due timers.
	mutating func step() {
		let arrivedA = toA.filter { $0.0 <= now }.map(\.1)
		toA.removeAll { $0.0 <= now }
		for bytes in arrivedA {
			capture(pair.a.receive(EndpointPair.packets([bytes]), unixTime: .milliseconds(now)), fromA: true)
		}
		let arrivedB = toB.filter { $0.0 <= now }.map(\.1)
		toB.removeAll { $0.0 <= now }
		for bytes in arrivedB {
			capture(pair.b.receive(EndpointPair.packets([bytes]), unixTime: .milliseconds(now)), fromA: false)
		}
		capture(pair.a.dispatchEvents(unixTime: .milliseconds(now)), fromA: true)
		capture(pair.b.dispatchEvents(unixTime: .milliseconds(now)), fromA: false)
	}
}

@Suite("W11 crossed and stale handshakes")
struct CrossedInitiationTests {
	@Test("Crossed initiations recover through jittered retries, not the 180 s cleanup")
	func crossedInitiationsRecover() {
		// Repeat so a lucky first retry cannot hide a lockstep regression.
		for _ in 0..<20 {
			var link = DelayedLink(delayMilliseconds: 30)
			link.send(fromA: true, 1)
			link.send(fromA: false, 2)
			var recovered: Int?
			var time = 0
			while time <= 60_000 {
				link.advance(to: time)
				link.step()
				if link.deliveredB == [EndpointPair.packet(1)], link.deliveredA == [EndpointPair.packet(2)] {
					recovered = time
					break
				}
				time += 5
			}
			// Without W11 neither side sends anything until the 180 s cleanup.
			#expect(recovered != nil, "queued packets were not delivered within 60 s")
			if let recovered { #expect(recovered >= 4500) }
		}
	}

	@Test("A tentative session older than RekeyTimeout no longer blocks a send-triggered initiation")
	func staleTentativeSessionYields() throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		try p.recvB(1)
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		// The response, and so A's confirmation, is lost.
		p.bToA = []
		// Inside RekeyTimeout the tentative session still blocks, as in Rust.
		try p.sendB(2, [2])
		#expect(p.bToA.isEmpty)
		// After it, B initiates instead of waiting for the 180 s cleanup.
		try p.sendB(7, [3])
		try EndpointPair.shapes(p.bToA, [.handshakeInitiation])
		try p.recvA(8)
		try EndpointPair.shapes(p.aToB, [.handshakeResponse])
		try p.recvB(9)
		try p.recvA(10)
		#expect(p.localA == [EndpointPair.packet(2), EndpointPair.packet(3)])
	}
}
