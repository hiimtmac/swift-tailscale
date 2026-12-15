// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The static-static agreement is computed once per peer and reused, as
// wireguard-go's precomputedStaticStatic; the messages are unchanged.
import Keys
import Noise
import Testing

@testable import Tunnel

@Suite("Cached static-static agreement")
struct StaticSecretCacheTests {
	static let psk = InlineArray<32, UInt8>(repeating: 11)

	static func initiationBytes(
		from initiator: inout Handshake<SuspendingClock>,
		key: borrowing NodePrivateKey,
		hybrid: Bool,
		senderID: SessionID,
		timestamp: TAI64N
	) throws -> [UInt8] {
		if hybrid {
			let sent = try initiator.initiateHybrid(staticKey: key, senderID: senderID, timestamp: timestamp)
			return sent.bytes.indices.map { sent.bytes[$0] }
		}
		let sent = try initiator.initiate(staticKey: key, senderID: senderID, timestamp: timestamp)
		return sent.indices.map { sent[$0] }
	}

	static func responseBytes(
		from responder: inout Handshake<SuspendingClock>,
		to received: consuming Tunnel::ReceivedHandshake,
		hybrid: Bool,
		senderID: SessionID
	) throws -> [UInt8] {
		if hybrid {
			let sent = try responder.respondHybrid(to: received, senderID: senderID, psk: psk)
			return sent.bytes.indices.map { sent.bytes[$0] }
		}
		let sent = try responder.respond(to: received, senderID: senderID, psk: psk)
		return sent.indices.map { sent[$0] }
	}

	/// One exchange from `initiator` to `responder`, the responder identifying
	/// the sender before authenticating it, as an endpoint does.
	static func exchange(
		from initiator: inout Handshake<SuspendingClock>,
		key initiatorKey: borrowing NodePrivateKey,
		to responder: inout Handshake<SuspendingClock>,
		key responderKey: borrowing NodePrivateKey,
		hybrid: Bool,
		round: Int
	) throws {
		let ids = (SessionID(UInt32(2 * round + 1)), SessionID(UInt32(2 * round + 2)))
		let timestamp = TAI64N(unixTime: .seconds(round))
		let packet = try Self.initiationBytes(
			from: &initiator,
			key: initiatorKey,
			hybrid: hybrid,
			senderID: ids.0,
			timestamp: timestamp
		)
		let initiation = try ReceivedInitiation(packet: packet.span, staticKey: responderKey)
		#expect(initiation.isHybrid == hybrid)
		let received = try responder.authenticate(initiation, staticKey: responderKey)
		#expect(received.timestamp == timestamp)
		let response = try Self.responseBytes(from: &responder, to: received, hybrid: hybrid, senderID: ids.1)
		var session = BidiSession(
			try initiator.finish(packet: response.span, staticKey: initiatorKey, psk: psk),
			clock: SuspendingClock()
		)
		var data = InlineArray<32, UInt8>(repeating: 0)
		var bytes = data.mutableSpan
		try session.encrypt(inPlace: &bytes)
		#expect(try responder.confirm(inPlace: &bytes).localID == ids.1)
	}

	@Test("Repeated exchanges in both directions reuse each side's agreement", arguments: [false, true])
	func repeated(hybrid: Bool) throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var first = Handshake(peerKey: b.publicKey, clock: SuspendingClock())
		var second = Handshake(peerKey: a.publicKey, clock: SuspendingClock())
		// Each side's first handshake is once an initiator and once a responder.
		for round in 0..<3 {
			try Self.exchange(from: &first, key: a, to: &second, key: b, hybrid: hybrid, round: 2 * round)
			try Self.exchange(from: &second, key: b, to: &first, key: a, hybrid: hybrid, round: 2 * round + 1)
		}
	}

	@Test("An initiation completes only with its own sender's handshake state")
	func wrongPeer() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		let c = NodePrivateKey()
		var first = Handshake(peerKey: b.publicKey, clock: SuspendingClock())
		var other = Handshake(peerKey: c.publicKey, clock: SuspendingClock())
		let packet = try first.initiate(staticKey: a, senderID: SessionID(1), timestamp: TAI64N(unixTime: .zero))
		let initiation = try ReceivedInitiation(packet: packet.span, staticKey: b)
		#expect(initiation.peerStaticKey == a.publicKey)
		do throws(TunnelHandshakeError) {
			_ = try other.authenticate(initiation, staticKey: b)
			Issue.record("Another peer's state authenticated the initiation")
		} catch {
			#expect(error == .wrongPeer)
		}
	}

	@Test("A wrong agreement fails payload authentication after the identity opens")
	func wrongSecret() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var first = Handshake(peerKey: b.publicKey, clock: SuspendingClock())
		let packet = try first.initiate(staticKey: a, senderID: SessionID(1), timestamp: TAI64N(unixTime: .zero))
		let initiation = try ReceivedInitiation(packet: packet.span, staticKey: b)
		let unrelated = try b.handshakeSecret(with: NodePrivateKey().publicKey)
		do throws(TunnelHandshakeError) {
			_ = try initiation.authenticate(staticSecret: unrelated)
			Issue.record("A wrong agreement authenticated the payload")
		} catch {
			#expect(error == .noise(.authenticationFailed))
		}
	}

	@Test("Low-order peer keys still fail the handshake before any message is built")
	func lowOrder() {
		let a = NodePrivateKey()
		var handshake = Handshake(peerKey: NodePublicKey(bytes: InlineArray(repeating: 0)), clock: SuspendingClock())
		#expect(throws: TunnelHandshakeError.noise(.invalidPublicKey)) {
			try handshake.initiate(staticKey: a, senderID: SessionID(1), timestamp: TAI64N(unixTime: .zero))
		}
		// A failed agreement is not cached: the next attempt fails the same way.
		#expect(throws: TunnelHandshakeError.noise(.invalidPublicKey)) {
			try handshake.initiateHybrid(staticKey: a, senderID: SessionID(2), timestamp: TAI64N(unixTime: .zero))
		}
	}
}
