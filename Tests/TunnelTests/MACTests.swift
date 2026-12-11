// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference-derived tests: ts_tunnel/src/macs.rs has no unit tests.
import CryptoPrimitives
import Keys
import Synchronization
import Testing

@testable import Tunnel

final class CookieClock: Clock {
	struct Instant: InstantProtocol {
		var offset: Duration

		func advanced(by duration: Duration) -> Self {
			Self(offset: offset + duration)
		}

		func duration(to other: Self) -> Duration {
			other.offset - offset
		}

		static func < (
			lhs: Self,
			rhs: Self
		) -> Bool {
			lhs.offset < rhs.offset
		}
	}
	let offset = Atomic<Duration>(.zero)
	var now: Instant { Instant(offset: offset.load(ordering: .relaxed)) }
	var minimumResolution: Duration { .nanoseconds(1) }

	func advance(to duration: Duration) {
		offset.store(duration, ordering: .relaxed)
	}

	func sleep(
		until deadline: Instant,
		tolerance: Duration?
	) async throws(CancellationError) {
		preconditionFailure("Cookie expiry never sleeps")
	}
}

@Suite("Tunnel cookie MAC reference behavior")
struct MACTests {
	@Test("Keyed BLAKE2s-128 agrees with RustCrypto at block boundaries")
	func keyedHash() {
		for line in CookieVectors.records.split(separator: "\n") {
			let fields = line.split(separator: " ")
			guard fields[0] == "mac" else { continue }
			let key = tunnelBytes(fields[1])
			let input = fields[2] == "-" ? [] : tunnelBytes(fields[2])
			let expected = tunnelBytes(fields[3])
			let output = Blake2s128MAC.authenticate(input.span, key: key.span)
			expectTunnel(tunnelArray(output.span) == expected)
		}
	}

	@Test("Rust XChaCha cookies, rejected tampering, strict 120-second expiry and MAC2")
	func cookies() {
		for line in CookieVectors.records.split(separator: "\n") {
			let fields = line.split(separator: " ")
			guard fields[0] == "cookie" else { continue }
			let peer = tunnelBytes(fields[1])
			let nonce = tunnelBytes(fields[2])
			let aad = tunnelBytes(fields[3])
			let cookie = tunnelBytes(fields[4])
			let ciphertext = tunnelBytes(fields[5])
			let key = NodePublicKey(bytes: InlineArray { peer[$0] })
			let clock = CookieClock()
			var sender = MACSender(peerKey: key, clock: clock)
			let receiver = MACReceiver(localKey: key)
			var packet = InlineArray<148, UInt8> { UInt8($0) }
			do {
				var bytes = packet.mutableSpan
				_ = sender.writeMACs(to: &bytes)
			}
			expectTunnel(receiver.verifyMACs(packet.span))
			var reply = CookieReply()
			reply.nonce = InlineArray { nonce[$0] }
			reply.cookieSealed = InlineArray { ciphertext[$0] }
			let handshakeMAC = InlineArray<16, UInt8> { aad[$0] }
			expectTunnel(sender.receiveCookie(reply, handshakeMAC: handshakeMAC))
			for i in 0..<32 {
				var bad = reply
				bad.cookieSealed[i] ^= 1
				expectTunnel(!sender.receiveCookie(bad, handshakeMAC: handshakeMAC))
			}
			for i in 0..<24 {
				var bad = reply
				bad.nonce[i] ^= 1
				expectTunnel(!sender.receiveCookie(bad, handshakeMAC: handshakeMAC))
			}
			var wrongMAC = handshakeMAC
			wrongMAC[0] ^= 1
			expectTunnel(!sender.receiveCookie(reply, handshakeMAC: wrongMAC))
			for time in [Duration.zero, .seconds(120) - .nanoseconds(1), .seconds(120)] {
				clock.advance(to: time)
				if time > .zero, time < .seconds(120) {
					var bad = reply
					bad.cookieSealed[31] ^= 1
					expectTunnel(!sender.receiveCookie(bad, handshakeMAC: handshakeMAC))
				}
				do {
					var bytes = packet.mutableSpan
					_ = sender.writeMACs(to: &bytes)
				}
				let expected =
					time < .seconds(120)
					? Blake2s128MAC.authenticate(packet.span.extracting(..<132), key: cookie.span)
					: InlineArray<16, UInt8>(repeating: 0)
				expectTunnel(tunnelArray(packet.span.extracting(132...)) == tunnelArray(expected.span))
				// Rust rejects a nonzero MAC2; this receiver issues cookies under load
				// (W8), so MAC1 alone decides and the guard owns MAC2.
				expectTunnel(receiver.verifyMACs(packet.span))
			}
		}
	}

	@Test("Complete MAC trailers agree with the unmodified Rust sender")
	func packetFixtures() {
		var count = 0
		for line in CookieVectors.records.split(separator: "\n") {
			let fields = line.split(separator: " ")
			guard fields[0] == "packet" else { continue }
			count += 1
			let key = tunnelBytes(fields[1])
			let expected = tunnelBytes(fields[2])
			var packet = expected
			for i in (packet.count - 32)..<packet.count { packet[i] = 0xa5 }
			let peer = NodePublicKey(bytes: InlineArray { key[$0] })
			let sender = MACSender(peerKey: peer, clock: CookieClock())
			do {
				var bytes = packet.mutableSpan
				sender.writeMACs(to: &bytes)
			}
			expectTunnel(packet == expected)
			expectTunnel(MACReceiver(localKey: peer).verifyMACs(packet.span))
		}
		#expect(count == 32)
	}

	@Test("MAC1 authenticates the prefix; short packets are rejected and MAC2 is left to the guard")
	func rejection() {
		let key = NodePublicKey(bytes: InlineArray(repeating: 7))
		let sender = MACSender(peerKey: key, clock: CookieClock())
		let receiver = MACReceiver(localKey: key)
		var packet = InlineArray<92, UInt8> { UInt8($0) }
		do {
			var bytes = packet.mutableSpan
			_ = sender.writeMACs(to: &bytes)
		}
		expectTunnel(receiver.verifyMACs(packet.span))
		for i in 0..<92 {
			var corrupt = packet
			corrupt[i] ^= 1
			// The last 16 bytes are MAC2, checked only under load (W8).
			expectTunnel(receiver.verifyMACs(corrupt.span) == (i >= 76))
		}
		for count in 0..<32 { expectTunnel(!receiver.verifyMACs(packet.span.extracting(..<count))) }
	}
}
