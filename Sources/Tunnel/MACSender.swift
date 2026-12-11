// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
package import Keys

/// Per-peer outbound cookie state; the injected monotonic clock controls expiry.
package struct MACSender<C: Clock<Duration>>: ~Copyable, Sendable {
	private let mac1Key: InlineArray<32, UInt8>
	private let mac2Key: InlineArray<32, UInt8>
	private let clock: C
	private var cookie: Cookie?

	// package: Swift Build's Darwin prelink localizes internal type descriptors that
	// release cross-module optimization references; `package` keeps them linkable.
	package struct Cookie: Sendable {
		let key: InlineArray<16, UInt8>
		let expiry: C.Instant
	}

	package init(
		peerKey: NodePublicKey,
		clock: C
	) {
		mac1Key = peerKey.cookieKey(label: mac1Label)
		mac2Key = peerKey.cookieKey(label: cookieLabel)
		self.clock = clock
	}

	/// The caller supplies a handshake packet with at least 32 trailer bytes.
	@discardableResult
	package func writeMACs(to packet: inout MutableSpan<UInt8>) -> InlineArray<16, UInt8> {
		precondition(packet.count >= 32)
		let offset = packet.count - 32
		let mac1 = Blake2s128MAC.authenticate(packet.span.extracting(..<offset), key: mac1Key.span)
		for i in 0..<16 { packet[offset + i] = mac1[i] }
		let mac2: InlineArray<16, UInt8>
		if let cookie, cookie.expiry > clock.now {
			mac2 = Blake2s128MAC.authenticate(
				packet.span.extracting(..<(offset + 16)),
				key: cookie.key.span
			)
		} else {
			mac2 = InlineArray(repeating: 0)
		}
		for i in 0..<16 { packet[offset + 16 + i] = mac2[i] }
		return mac1
	}

	/// Authentication failure preserves the previous cookie and its expiry.
	@discardableResult
	package mutating func receiveCookie(
		_ reply: CookieReply,
		handshakeMAC: InlineArray<16, UInt8>
	) -> Bool {
		var key = InlineArray<16, UInt8> { reply.cookieSealed[$0] }
		let tag = InlineArray<16, UInt8> { reply.cookieSealed[16 + $0] }
		do {
			var bytes = key.mutableSpan
			try XChaCha20Poly1305.open(
				key: mac2Key,
				nonce: reply.nonce,
				authenticating: handshakeMAC.span,
				inPlace: &bytes,
				tag: tag
			)
		} catch {
			return false
		}
		cookie = Cookie(key: key, expiry: clock.now.advanced(by: .seconds(120)))
		return true
	}
}
