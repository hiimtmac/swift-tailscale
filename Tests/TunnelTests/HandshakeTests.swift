// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_tunnel/src/handshake.rs.
import CryptoPrimitives
import Keys
import Noise
import Testing

@testable import Tunnel

func tunnelBytes(_ hex: Substring) -> [UInt8] {
	let text = Array(hex.utf8)

	func nibble(_ c: UInt8) -> UInt8 {
		c <= 57 ? c - 48 : c - 87
	}

	return stride(from: 0, to: text.count, by: 2).map { nibble(text[$0]) * 16 + nibble(text[$0 + 1]) }
}

func tunnelArray(_ bytes: Span<UInt8>) -> [UInt8] {
	bytes.indices.map { bytes[$0] }
}

@Suite("ts_tunnel::handshake::tests")
struct HandshakeTests {
	@Test("test_handshake")
	func handshake() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		let psk = InlineArray<32, UInt8>(repeating: 11)
		var first = Handshake(peerKey: b.publicKey, clock: SuspendingClock())
		var second = Handshake(peerKey: a.publicKey, clock: SuspendingClock())
		let initiation = try first.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		let incoming = try Tunnel::ReceivedHandshake(packet: initiation.span, staticKey: b)
		expectTunnel(incoming.peerStaticKey == a.publicKey)
		let response = try second.respond(to: incoming, senderID: SessionID(2), psk: psk)
		expectTunnel(second.sessionID == SessionID(2))
		let keys = try first.finish(packet: response.span, staticKey: a, psk: psk)
		// Even a correctly authenticated overlimit packet cannot promote the responder.
		var overlimit = try transportPacket(
			counter: UInt64.max - 8192,
			cipher: keys.keys.initiatorToResponder
		)
		do {
			var bytes = overlimit.mutableSpan
			#expect(throws: TransportError.replayedCounter) { _ = try second.confirm(inPlace: &bytes) }
		}
		expectTunnel(second.isActive && second.sessionID == SessionID(2))
		var initiator = BidiSession(keys, clock: SuspendingClock())
		expectTunnel(!first.isActive)
		expectTunnel(initiator.localID == SessionID(1) && initiator.peerID == SessionID(2))
		var xyzzy = transportPacket(Array("xyzzy".utf8))
		do {
			var bytes = xyzzy.mutableSpan
			try initiator.encrypt(inPlace: &bytes)
		}
		let replay = xyzzy
		var bad = xyzzy
		bad[bad.count - 1] ^= 1
		do {
			var bytes = bad.mutableSpan
			#expect(throws: TransportError.cipher(.authenticationFailed)) {
				_ = try second.confirm(inPlace: &bytes)
			}
		}
		expectTunnel(second.isActive)
		var responder: BidiSession<SuspendingClock>
		do {
			var bytes = xyzzy.mutableSpan
			responder = try second.confirm(inPlace: &bytes)
		}
		#expect(Array(xyzzy[16..<(xyzzy.count - 16)]) == Array("xyzzy".utf8))
		expectTunnel(!second.isActive)
		var duplicate = replay
		do {
			var bytes = duplicate.mutableSpan
			#expect(throws: TransportError.replayedCounter) { _ = try responder.decrypt(inPlace: &bytes) }
		}
		var plover = transportPacket(Array("plover".utf8))
		var bytes = plover.mutableSpan
		try responder.encrypt(inPlace: &bytes)
		let plaintext = try initiator.decrypt(inPlace: &bytes)
		expectTunnel(tunnelArray(bytes.span.extracting(plaintext)) == Array("plover".utf8))
	}

	@Test("test_invalid_response_ignored")
	func invalidResponse() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		let psk = InlineArray<32, UInt8>(repeating: 11)
		var first = Handshake(peerKey: b.publicKey, clock: SuspendingClock())
		var second = Handshake(peerKey: a.publicKey, clock: SuspendingClock())
		let initiation = try first.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		let incoming = try Tunnel::ReceivedHandshake(packet: initiation.span, staticKey: b)
		let response = try second.respond(to: incoming, senderID: SessionID(2), psk: psk)
		let empty = InlineArray<92, UInt8>(repeating: 0)
		#expect(throws: TunnelHandshakeError.self) {
			_ = try first.finish(packet: empty.span, staticKey: a, psk: psk)
		}
		var corrupt = response
		corrupt[15] &+= 1
		#expect(throws: TunnelHandshakeError.invalidMAC) {
			_ = try first.finish(packet: corrupt.span, staticKey: a, psk: psk)
		}
		// Recompute MAC1 so this actually reaches Noise, unlike upstream's second rejection.
		let macs = MACSender(peerKey: a.publicKey, clock: SuspendingClock())
		do {
			var bytes = corrupt.mutableSpan
			_ = macs.writeMACs(to: &bytes)
		}
		#expect(throws: TunnelHandshakeError.self) {
			_ = try first.finish(packet: corrupt.span, staticKey: a, psk: psk)
		}
		expectTunnel(first.isActive)
		_ = try first.finish(packet: response.span, staticKey: a, psk: psk)
		expectTunnel(!first.isActive)
	}

	@Test("Authenticated replay rejection survives abandon and preserves pending state")
	func replay() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		let psk = InlineArray<32, UInt8>(repeating: 0)
		var first = Handshake(peerKey: b.publicKey, clock: SuspendingClock())
		var second = Handshake(peerKey: a.publicKey, clock: SuspendingClock())
		for seconds in [2, 2, 1, 3] {
			let packet = try first.initiate(
				staticKey: a,
				senderID: SessionID(1),
				timestamp: TAI64N(unixTime: .seconds(seconds))
			)
			let received = try Tunnel::ReceivedHandshake(packet: packet.span, staticKey: b)
			if seconds == 1 || (seconds == 2 && second.isActive) {
				do {
					_ = try second.respond(to: received, senderID: SessionID(9), psk: psk)
					Issue.record("Replay accepted")
				} catch {
					expectTunnel(error == .replayedTimestamp)
				}
				expectTunnel(second.sessionID == SessionID(2))
			} else {
				_ = try second.respond(to: received, senderID: SessionID(2), psk: psk)
			}
		}
		second.abandon()
		let packet = try first.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .seconds(3))
		)
		let received = try Tunnel::ReceivedHandshake(packet: packet.span, staticKey: b)
		do {
			_ = try second.respond(to: received, senderID: SessionID(3), psk: psk)
			Issue.record("Replay accepted after abandon")
		} catch {
			expectTunnel(error == .replayedTimestamp)
		}
		expectTunnel(!second.isActive)
	}
}

// Evaluate ownership-sensitive expressions before Swift Testing's diagnostic
// macros attempt to capture their noncopyable owners or nonescapable arguments.
func expectTunnel(
	_ condition: Bool,
	sourceLocation: SourceLocation = #_sourceLocation
) {
	#expect(condition, sourceLocation: sourceLocation)
}
