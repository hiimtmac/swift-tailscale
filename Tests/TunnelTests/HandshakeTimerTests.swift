// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_tunnel/src/endpoint.rs and handshake.rs.
import Keys
import RuntimeSupport
import Testing

@testable import Tunnel

@Suite("Tunnel handshake timer policy")
struct HandshakeTimerTests {
	@Test("ts_tunnel::endpoint::tests::test_handshake_timeout (timer transitions)")
	func retries() throws {
		let clock = CookieClock()
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var handshake = Handshake(peerKey: b.publicKey, clock: clock)
		_ = try handshake.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		expectTunnel(handshake.nextDispatchRange?.start.offset == .milliseconds(4500))
		expectTunnel(handshake.nextDispatchRange?.end.offset == .milliseconds(5500))
		for seconds in stride(from: 5, to: 90, by: 5) {
			clock.advance(to: .seconds(seconds))
			let packet = try handshake.retry(
				staticKey: a,
				senderID: SessionID(UInt32(seconds)),
				timestamp: TAI64N(unixTime: .seconds(seconds))
			)
			#expect(packet != nil)
		}
		clock.advance(to: .seconds(90))
		#expect(throws: TunnelHandshakeError.timeout) {
			_ = try handshake.retry(
				staticKey: a,
				senderID: SessionID(90),
				timestamp: TAI64N(unixTime: .seconds(90))
			)
		}
		expectTunnel(!handshake.isActive && handshake.nextDispatchRange == nil)
		clock.advance(to: .seconds(95))
		_ = try handshake.initiate(
			staticKey: a,
			senderID: SessionID(95),
			timestamp: TAI64N(unixTime: .seconds(95))
		)
		expectTunnel(handshake.isActive)
		handshake.abandon()
		expectTunnel(handshake.nextDispatchRange == nil)
	}

	@Test("Early retry polls and invalid responses preserve pending deadlines")
	func earlyAndInvalid() throws {
		let clock = CookieClock()
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var handshake = Handshake(peerKey: b.publicKey, clock: clock)
		_ = try handshake.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		clock.advance(to: .milliseconds(4499))
		let early = try handshake.retry(
			staticKey: a,
			senderID: SessionID(2),
			timestamp: TAI64N(unixTime: .seconds(1))
		)
		#expect(early == nil)
		let invalid = InlineArray<92, UInt8>(repeating: 0)
		#expect(throws: TunnelHandshakeError.self) {
			_ = try handshake.finish(packet: invalid.span, staticKey: a, psk: InlineArray(repeating: 0))
		}
		expectTunnel(handshake.nextDispatchRange?.end.offset == .milliseconds(5500))
	}

	@Test("ts_tunnel::endpoint::tests::responder_timeout (tentative keys)")
	func tentativeExpiry() throws {
		let clock = CookieClock()
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var first = Handshake(peerKey: b.publicKey, clock: clock)
		var second = Handshake(peerKey: a.publicKey, clock: clock)
		let initiation = try first.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		clock.advance(to: .seconds(1))
		let received = try ReceivedHandshake(packet: initiation.span, staticKey: b)
		_ = try second.respond(to: received, senderID: SessionID(2), psk: InlineArray(repeating: 0))
		expectTunnel(second.nextDispatchRange?.start.offset == .seconds(181))
		expectTunnel(second.nextDispatchRange?.end.offset == .seconds(186))
		clock.advance(to: .seconds(181))
		second.cleanupExpired()
		expectTunnel(second.isActive)
		clock.advance(to: .seconds(182))
		second.cleanupExpired()
		expectTunnel(!second.isActive && second.nextDispatchRange == nil)
	}
}

extension HandshakeTimerTests {
	@Test("Successful completion removes retry state; stale retry cannot restart it")
	func completed() throws {
		let clock = CookieClock()
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var first = Handshake(peerKey: b.publicKey, clock: clock)
		var second = Handshake(peerKey: a.publicKey, clock: clock)
		let packet = try first.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		let received = try ReceivedHandshake(packet: packet.span, staticKey: b)
		let response = try second.respond(
			to: received,
			senderID: SessionID(2),
			psk: InlineArray(repeating: 0)
		)
		_ = try first.finish(packet: response.span, staticKey: a, psk: InlineArray(repeating: 0))
		expectTunnel(first.nextDispatchRange == nil)
		clock.advance(to: .seconds(5))
		#expect(throws: TunnelHandshakeError.wrongState) {
			_ = try first.retry(
				staticKey: a,
				senderID: SessionID(3),
				timestamp: TAI64N(unixTime: .seconds(5))
			)
		}
		expectTunnel(!first.isActive)
	}

	@Test("Delayed wakeups preserve the fixed deadline and do not replay missed retries")
	func delayed() throws {
		let clock = CookieClock()
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var state = Handshake(peerKey: b.publicKey, clock: clock)
		_ = try state.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		clock.advance(to: .seconds(89))
		let retry = try state.retry(
			staticKey: a,
			senderID: SessionID(2),
			timestamp: TAI64N(unixTime: .seconds(89))
		)
		#expect(retry != nil)
		expectTunnel(state.nextDispatchRange?.end.offset == .milliseconds(94500))
		clock.advance(to: .seconds(95))
		#expect(throws: TunnelHandshakeError.timeout) {
			_ = try state.retry(
				staticKey: a,
				senderID: SessionID(3),
				timestamp: TAI64N(unixTime: .seconds(95))
			)
		}
		expectTunnel(!state.isActive)
	}
}
