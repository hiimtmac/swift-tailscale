// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Keys
import Noise
import Testing

@testable import Tunnel

@Suite("Tunnel handshake state safety")
struct TunnelHandshakeSafetyTests {
	@Test("Deterministic Rust initiation and cookie seeds authenticate")
	func rustAuthenticatedSeeds() throws {
		let local = try NodePrivateKey(bytes: InlineArray(repeating: 9))
		let peer = try NodePrivateKey(bytes: InlineArray(repeating: 7))
		var count = 0
		for line in CookieVectors.records.split(separator: "\n") {
			let fields = line.split(separator: " ")
			if fields[0] == "initiation" {
				let packet = tunnelBytes(fields[1])
				let received = try Tunnel::ReceivedHandshake(packet: packet.span, staticKey: local)
				expectTunnel(received.peerStaticKey == peer.publicKey)
				expectTunnel(received.timestamp == TAI64N(unixTime: .zero))
				count += 1
			} else if fields[0] == "cookieSeed" {
				let packet = tunnelBytes(fields[1])
				guard case .cookieReply(let reply) = try Message(packet.span) else {
					Issue.record("Expected a cookie reply")
					continue
				}
				var sender = MACSender(peerKey: local.publicKey, clock: CookieClock())
				expectTunnel(sender.receiveCookie(reply, handshakeMAC: InlineArray(repeating: 0)))
				count += 1
			}
		}
		#expect(count == 2)
	}

	@Test("Malformed packets, remac'd Noise mutations, wrong IDs and PSKs preserve retry")
	func hostileResponse() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var first = Handshake(peerKey: b.publicKey, clock: CookieClock())
		var second = Handshake(peerKey: a.publicKey, clock: CookieClock())
		let psk = InlineArray<32, UInt8>(repeating: 11)
		let initPacket = try first.initiate(
			staticKey: a,
			senderID: SessionID(42),
			timestamp: TAI64N(unixTime: .zero)
		)
		let received = try Tunnel::ReceivedHandshake(packet: initPacket.span, staticKey: b)
		let response = try second.respond(to: received, senderID: SessionID(43), psk: psk)
		for length in 0..<92 {
			#expect(throws: TunnelHandshakeError.invalidMessage) {
				_ = try first.finish(packet: response.span.extracting(..<length), staticKey: a, psk: psk)
			}
		}
		let sender = MACSender(peerKey: a.publicKey, clock: CookieClock())
		for i in 12..<60 {
			var corrupt = response
			corrupt[i] ^= 1
			do {
				var bytes = corrupt.mutableSpan
				sender.writeMACs(to: &bytes)
			}
			#expect(throws: TunnelHandshakeError.self) {
				_ = try first.finish(packet: corrupt.span, staticKey: a, psk: psk)
			}
			expectTunnel(first.isActive)
		}
		var wrongID = response
		wrongID[8] ^= 1
		do {
			var bytes = wrongID.mutableSpan
			sender.writeMACs(to: &bytes)
		}
		#expect(throws: TunnelHandshakeError.wrongReceiver) {
			_ = try first.finish(packet: wrongID.span, staticKey: a, psk: psk)
		}
		#expect(throws: TunnelHandshakeError.self) {
			_ = try first.finish(packet: response.span, staticKey: a, psk: InlineArray(repeating: 12))
		}
		_ = try first.finish(packet: response.span, staticKey: a, psk: psk)
		#expect(throws: TunnelHandshakeError.wrongState) {
			_ = try first.finish(packet: response.span, staticKey: a, psk: psk)
		}
	}

	@Test("Every initiation byte before MAC2, malformed lengths, wrong local key and remac'd Noise fail")
	func hostileInitiation() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		var state = Handshake(peerKey: b.publicKey, clock: CookieClock())
		let packet = try state.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		for length in 0..<148 {
			#expect(throws: TunnelHandshakeError.invalidMessage) {
				_ = try Tunnel::ReceivedHandshake(packet: packet.span.extracting(..<length), staticKey: b)
			}
		}
		// MAC2 (the last 16 bytes) is the under-load guard's business (W8);
		// Rust rejected any nonzero MAC2 here.
		for i in 0..<132 {
			var corrupt = packet
			corrupt[i] ^= 1
			#expect(throws: TunnelHandshakeError.self) {
				_ = try Tunnel::ReceivedHandshake(packet: corrupt.span, staticKey: b)
			}
		}
		for i in 132..<148 {
			var corrupt = packet
			corrupt[i] ^= 1
			#expect(throws: Never.self) {
				_ = try Tunnel::ReceivedHandshake(packet: corrupt.span, staticKey: b)
			}
		}
		let sender = MACSender(peerKey: b.publicKey, clock: CookieClock())
		for i in 8..<116 {
			var corrupt = packet
			corrupt[i] ^= 1
			do {
				var bytes = corrupt.mutableSpan
				sender.writeMACs(to: &bytes)
			}
			#expect(throws: TunnelHandshakeError.self) {
				_ = try Tunnel::ReceivedHandshake(packet: corrupt.span, staticKey: b)
			}
		}
		#expect(throws: TunnelHandshakeError.invalidMAC) {
			_ = try Tunnel::ReceivedHandshake(packet: packet.span, staticKey: a)
		}
		let received = try Tunnel::ReceivedHandshake(packet: packet.span, staticKey: b)
		expectTunnel(received.timestamp == TAI64N(unixTime: .zero))
		expectTunnel(received.peerStaticKey == a.publicKey)
	}

	@Test("Wrong peer and invalid confirmation preserve the tentative owner")
	func transitionFailures() throws {
		let a = NodePrivateKey()
		let b = NodePrivateKey()
		let c = NodePrivateKey()
		let psk = InlineArray<32, UInt8>(repeating: 0)
		var first = Handshake(peerKey: b.publicKey, clock: CookieClock())
		var second = Handshake(peerKey: a.publicKey, clock: CookieClock())
		var third = Handshake(peerKey: b.publicKey, clock: CookieClock())
		let initiation = try first.initiate(
			staticKey: a,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		let received = try Tunnel::ReceivedHandshake(packet: initiation.span, staticKey: b)
		_ = try second.respond(to: received, senderID: SessionID(2), psk: psk)
		let thirdPacket = try third.initiate(
			staticKey: c,
			senderID: SessionID(3),
			timestamp: TAI64N(unixTime: .seconds(100))
		)
		let wrongPeer = try Tunnel::ReceivedHandshake(packet: thirdPacket.span, staticKey: b)
		do {
			_ = try second.respond(to: wrongPeer, senderID: SessionID(4), psk: psk)
			Issue.record("Wrong peer accepted")
		} catch {
			expectTunnel(error == .wrongPeer)
		}
		expectTunnel(second.sessionID == SessionID(2))
		var invalid = InlineArray<32, UInt8>(repeating: 0)
		var bytes = invalid.mutableSpan
		#expect(throws: TransportError.invalidMessage) {
			_ = try second.confirm(inPlace: &bytes)
		}
		expectTunnel(second.sessionID == SessionID(2))
		second.abandon()
		expectTunnel(!second.isActive)
		#expect(throws: TransportError.noPendingSession) {
			_ = try second.confirm(inPlace: &bytes)
		}
	}
}
