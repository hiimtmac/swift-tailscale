// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// wireguard-go device/receive.go, cookie.go and ratelimiter.go behavior (reference difference W8).
import Compatibility
import Keys
import Testing

@testable import Tunnel

/// A 148-byte initiation whose Noise body is garbage but whose MACs are valid
/// for `responder`: it passes MAC1 and fails only inside Noise, as a flood would.
private func forgedInitiation(
	using sender: borrowing MACSender<CookieClock>,
	senderID: UInt32 = 7
) -> [UInt8] {
	var bytes = [UInt8](repeating: 0x5a, count: 148)
	bytes[0] = 1
	bytes[1] = 0
	bytes[2] = 0
	bytes[3] = 0
	for index in 0..<4 { bytes[4 + index] = UInt8(truncatingIfNeeded: senderID >> (8 * index)) }
	var span = bytes.mutableSpan
	sender.writeMACs(to: &span)
	return bytes
}

private func source(_ last: UInt8, port: UInt16 = 41641) -> HandshakeSource {
	HandshakeSource(
		addressV6: InlineArray { [10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: last][$0] ?? 0 },
		port: port
	)
}

@Suite("WireGuard handshake load defenses (W8)")
struct HandshakeGuardTests {
	@Test("A burst puts the endpoint under load; only cookies and the per-host budget admit work")
	func underLoad() throws {
		let clock = CookieClock()
		let responder = NodePrivateKey().publicKey
		var defenses = HandshakeGuard<CookieClock>(localKey: responder)
		var sender = MACSender(peerKey: responder, clock: clock)
		let attacker = source(1)
		var packet = forgedInitiation(using: sender)
		var processed = 0
		var replies: [CookieReply] = []
		for _ in 0..<200 {
			switch defenses.admit(packet.span, senderID: SessionID(7), from: attacker, now: clock.now) {
			case .process: processed += 1
			case .drop: Issue.record("Without a cookie, an initiation under load is answered, not dropped")
			case .cookie(let reply): replies.append(reply)
			}
		}
		// The 128th initiation in one second sets the load, so it gets the first cookie reply.
		#expect(processed == HandshakeGuard<CookieClock>.loadThreshold - 1)
		#expect(replies.count == 200 - processed)
		let reply = try #require(replies.first)
		#expect(reply.receiverID == SessionID(7))

		// The real sender opens the cookie with the initiation's MAC1 and sends MAC2.
		let mac1 = InlineArray<16, UInt8> { packet[116 + $0] }
		let opened = sender.receiveCookie(reply, handshakeMAC: mac1)
		#expect(opened)
		packet = forgedInitiation(using: sender)
		// wireguard-go ratelimiter_test.go TestRatelimiter: each step sleeps its
		// wait plus one nanosecond. 20 per second with a burst of five.
		let cost = HandshakeGuard<CookieClock>.packetCost
		let steps: [(wait: Duration, allowed: Bool)] = [
			(.zero, true), (.zero, true), (.zero, true), (.zero, true), (.zero, true), (.zero, false),
			(cost, true), (.zero, false), (cost * 2, true), (.zero, true), (.zero, false),
		]
		var elapsed = Duration.zero
		for (index, step) in steps.enumerated() {
			elapsed += step.wait + .nanoseconds(1)
			clock.advance(to: elapsed)
			let decision = defenses.admit(packet.span, senderID: SessionID(7), from: attacker, now: clock.now)
			switch decision {
			case .process: #expect(step.allowed, "step \(index)")
			case .drop: #expect(!step.allowed, "step \(index)")
			case .cookie: Issue.record("A valid MAC2 is not answered with another cookie (step \(index))")
			}
		}

		// The cookie is bound to its source address and port.
		for other in [source(2), source(1, port: 41642)] {
			if case .cookie = defenses.admit(packet.span, senderID: SessionID(7), from: other, now: clock.now) {
			} else {
				Issue.record("A cookie from another source must not pass MAC2")
			}
		}
	}

	@Test("Without load MAC2 is ignored, and an expired secret invalidates issued cookies")
	func loadEndsAndSecretsExpire() throws {
		let clock = CookieClock()
		let responder = NodePrivateKey().publicKey
		var defenses = HandshakeGuard<CookieClock>(localKey: responder)
		var sender = MACSender(peerKey: responder, clock: clock)
		let peer = source(9)
		var packet = forgedInitiation(using: sender)
		var reply: CookieReply?
		for _ in 0..<HandshakeGuard<CookieClock>.loadThreshold {
			if case .cookie(let value) = defenses.admit(packet.span, senderID: SessionID(7), from: peer, now: clock.now)
			{
				reply = value
			}
		}
		let issued = try #require(reply)
		let mac1 = InlineArray<16, UInt8> { packet[116 + $0] }
		let opened = sender.receiveCookie(issued, handshakeMAC: mac1)
		#expect(opened)
		packet = forgedInitiation(using: sender)
		// Two quiet seconds end the load: a stale or absent MAC2 no longer matters.
		clock.advance(to: .seconds(2))
		var garbled = packet
		for index in 132..<148 { garbled[index] ^= 0xff }
		for bytes in [packet, garbled] {
			if case .process = defenses.admit(bytes.span, senderID: SessionID(7), from: peer, now: clock.now) {
			} else {
				Issue.record("Without load every MAC1-valid initiation is processed")
			}
		}
		// The secret outlives the sender's 120-second cookie by design; past it,
		// a renewed burst issues a fresh cookie instead of accepting the old one.
		clock.advance(to: .seconds(123))
		var answered = false
		for _ in 0..<HandshakeGuard<CookieClock>.loadThreshold {
			if case .cookie = defenses.admit(packet.span, senderID: SessionID(7), from: peer, now: clock.now) {
				answered = true
			}
		}
		#expect(answered)
	}

	@Test(
		"A flooded responder answers a real initiator with a cookie, then completes its MAC2 retry",
		arguments: [false, true]
	)
	func endpointCookieHandshake(hybrid: Bool) throws {
		// The hybrid sizes (1,348 and 1,196 bytes) keep their trailing MACs.
		var pair = EndpointPair(hybridA: hybrid, hybridB: hybrid)
		let floodSender = MACSender(peerKey: pair.bKey, clock: pair.clock)
		var forged: [[UInt8]] = []
		for id in 0..<UInt32(200) { forged.append(forgedInitiation(using: floodSender, senderID: id + 1000)) }
		let flooder = source(66)
		let initiator = source(1)
		func flood(_ pair: inout EndpointPair) {
			let output = pair.b.receive(EndpointPair.packets(forged), unixTime: .zero, from: flooder)
			let responses = output.toPeers.count
			let cookies = output.toSource.count
			#expect(responses == 0)
			#expect(cookies > 0)
		}

		flood(&pair)
		try pair.sendA(0, [1])
		let sent = pair.aToB.popLast()
		let initiation = try #require(sent)
		var output = pair.b.receive(EndpointPair.packets([initiation]), unixTime: .zero, from: initiator)
		var responses = output.toPeers.count
		var cookies = output.toSource.count
		#expect(responses == 0)
		#expect(cookies == 1)
		let cookie = EndpointPair.snapshot(output.toSource[0])
		#expect(cookie.count == 64 && cookie[0] == 3)
		_ = pair.a.receive(EndpointPair.packets([cookie]), unixTime: .zero)

		// Keep the responder under load until the initiator's five-second retry.
		pair.at(5)
		flood(&pair)
		let retry = pair.a.dispatchEvents(unixTime: .seconds(5))
		var retries: [[UInt8]] = []
		var local: [[UInt8]] = []
		EndpointPair.collect(retry, wire: &retries, local: &local)
		let retried = try #require(retries.last)
		#expect(retried[0] == 1 && retried.count == (hybrid ? 1348 : 148))
		#expect(retried[(retried.count - 16)...].contains { $0 != 0 })
		output = pair.b.receive(EndpointPair.packets([retried]), unixTime: .seconds(5), from: initiator)
		responses = output.toPeers.count
		cookies = output.toSource.count
		#expect(cookies == 0)
		#expect(responses == 1)
		let response = EndpointPair.snapshot(output.toPeers[0].packet)
		#expect(response[0] == 2 && response.count == (hybrid ? 1196 : 92))
	}
}
