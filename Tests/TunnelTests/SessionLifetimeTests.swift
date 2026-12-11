// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference-derived session policy, tailscale-rs v0.6.1 ts_tunnel/src/session.rs.
import CryptoPrimitives
import RuntimeSupport
import Testing

@testable import Tunnel

@Suite("Tunnel session lifetime policy")
struct SessionLifetimeTests {
	@Test("Exact 120/180-second boundaries and responder role", arguments: [true, false])
	func boundaries(initiator: Bool) {
		let clock = CookieClock()
		let session = BidiSession.timedSession(clock: clock, initiator: initiator)
		for time in [
			Duration.seconds(120), .seconds(120) + .nanoseconds(1),
			.seconds(180), .seconds(180) + .nanoseconds(1),
		] {
			clock.advance(to: time)
			expectTunnel(session.needsRotation == (initiator && time > .seconds(120)))
			expectTunnel(session.expired == (time > .seconds(180)))
		}
	}

	@Test("Rotation retains the old receiving key and its original expiry")
	func rotation() throws {
		let clock = CookieClock()
		var session = Session(clock: clock)
		expectTunnel(!session.isActive && session.needsRotation)
		session.activate(BidiSession.timedSession(clock: clock))
		clock.advance(to: .seconds(121))
		expectTunnel(session.needsRotation)
		session.activate(BidiSession.timedSession(clock: clock, localID: 3))
		expectTunnel(!session.needsRotation)
		expectTunnel(session.nextDispatchRange?.end.offset == .seconds(185))
		let sender = ChaCha20Poly1305(key: InlineArray(repeating: 9))
		for id: UInt32 in [1, 3] {
			var packet = try transportPacket(counter: 0, cipher: sender, receiverID: SessionID(id))
			var bytes = packet.mutableSpan
			_ = try session.decrypt(inPlace: &bytes)
		}
		for seconds in [132, 143] {
			clock.advance(to: .seconds(seconds))
			_ = try session.sendKeepaliveIfDue()
		}
		clock.advance(to: .seconds(181))
		session.cleanupExpired()
		expectTunnel(session.isActive)
		expectTunnel(session.nextDispatchRange?.end.offset == .seconds(306))
		var old = try transportPacket(counter: 1, cipher: sender, receiverID: SessionID(1))
		do {
			var bytes = old.mutableSpan
			#expect(throws: TransportError.wrongReceiver) { _ = try session.decrypt(inPlace: &bytes) }
		}
		clock.advance(to: .seconds(302))
		var packet = InlineArray<32, UInt8>(repeating: 0)
		var bytes = packet.mutableSpan
		#expect(throws: TransportError.noActiveSession) { try session.encrypt(inPlace: &bytes) }
		expectTunnel(!session.isActive && session.nextDispatchRange == nil)
	}

	@Test("Promotion does not reset the responder's key age")
	func originalAge() {
		let clock = CookieClock()
		let tentative = BidiSession.timedSession(clock: clock, initiator: false)
		clock.advance(to: .seconds(100))
		var session = Session(clock: clock)
		session.activate(tentative)
		expectTunnel(session.nextDispatchRange?.end.offset == .seconds(185))
		clock.advance(to: .seconds(181))
		session.cleanupExpired()
		expectTunnel(!session.isActive)
		session.deactivate()
		expectTunnel(session.nextDispatchRange == nil)
	}
}

extension BidiSession {
	static func timedSession(
		clock: C,
		localID: UInt32 = 1,
		peerID: UInt32 = 2,
		initiator: Bool = true
	) -> BidiSession<C> {
		BidiSession(
			sendCipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			receive: ReceiveSession(
				cipher: ChaCha20Poly1305(key: InlineArray(repeating: 9)),
				id: SessionID(localID),
				clock: clock
			),
			peerID: SessionID(peerID),
			isInitiator: initiator
		)
	}
}
