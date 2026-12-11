// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_tunnel/src/session.rs.
import CryptoPrimitives
import Testing

@testable import Tunnel

func transportPacket(_ text: [UInt8]) -> [UInt8] {
	Array(repeating: 0, count: 16) + text + Array(repeating: 0, count: 16)
}

@Suite("ts_tunnel::session::tests")
struct SessionTests {
	@Test("test_session_parts")
	func parts() throws {
		var send = BidiSession.transportSender()
		var recv = ReceiveSession(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			id: SessionID(2),
			clock: SuspendingClock()
		)
		let cleartext = Array("foobar".utf8)
		for counter: UInt64 in 0..<2 {
			var packet = transportPacket(cleartext)
			var bytes = packet.mutableSpan
			try send.encrypt(inPlace: &bytes)
			expectTunnel(bytes.count == 38)
			guard case .transportDataHeader(let header) = try Message(bytes.span) else {
				Issue.record("Expected transport data")
				return
			}
			#expect(header.receiverID == SessionID(2))
			#expect(header.nonce == counter)
			let plaintext = try recv.decrypt(inPlace: &bytes)
			expectTunnel(tunnelArray(bytes.span.extracting(plaintext)) == cleartext)
		}
	}

	@Test("test_nonce_limit")
	func nonceLimit() {
		var nonces = NonceGenerator(startingAt: NonceGenerator.rejectAfterMessages)
		var batch = nonces.batch(1)
		expectTunnel(batch.next() == NonceGenerator.rejectAfterMessages)
		expectTunnel(batch.next() == nil)
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("test_nonce_limit_exceeded", .disabled("Exit tests are unavailable on this platform"))
		func nonceLimitExceeded() {}
	#else
		@Test("test_nonce_limit_exceeded")
		func nonceLimitExceeded() async {
			await #expect(processExitsWith: .failure) {
				var nonces = NonceGenerator(startingAt: NonceGenerator.rejectAfterMessages + 1)
				_ = nonces.batch(1)
			}
		}
	#endif

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("test_nonce_limit_exceeded_batch", .disabled("Exit tests are unavailable on this platform"))
		func nonceLimitExceededBatch() {}
	#else
		@Test("test_nonce_limit_exceeded_batch")
		func nonceLimitExceededBatch() async {
			await #expect(processExitsWith: .failure) {
				var nonces = NonceGenerator(startingAt: NonceGenerator.rejectAfterMessages - 10)
				_ = nonces.batch(20)
			}
		}
	#endif

	@Test("test_session_timers")
	func timers() {
		let clock = CookieClock()
		let recv = ReceiveSession(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			id: SessionID(2),
			clock: clock
		)
		let bidi = BidiSession(
			sendCipher: ChaCha20Poly1305(key: InlineArray(repeating: 9)),
			receive: ReceiveSession(
				cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
				id: SessionID(1),
				clock: clock
			),
			peerID: SessionID(2),
			isInitiator: true
		)
		for seconds in [0, 119, 121, 181] {
			clock.advance(to: .seconds(seconds))
			expectTunnel(recv.expired == (seconds > 180))
			expectTunnel(bidi.expired == (seconds > 180))
			expectTunnel(bidi.needsRotation == (seconds > 120))
		}
	}

	@Test("Unused nonce reservations are never recycled")
	func reservation() {
		var nonces = NonceGenerator()
		do {
			var first = nonces.batch(4)
			expectTunnel(first.next() == 0)
		}
		var empty = nonces.batch(0)
		expectTunnel(empty.next() == nil)
		var next = nonces.batch(2)
		expectTunnel(next.next() == 4)
		expectTunnel(next.next() == 5)
		expectTunnel(next.next() == nil)
	}
}

extension BidiSession where C == SuspendingClock {
	static func transportSender() -> BidiSession<SuspendingClock> {
		BidiSession(
			sendCipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			receive: ReceiveSession(
				cipher: ChaCha20Poly1305(key: InlineArray(repeating: 9)),
				id: SessionID(1),
				clock: SuspendingClock()
			),
			peerID: SessionID(2),
			isInitiator: true
		)
	}
}
