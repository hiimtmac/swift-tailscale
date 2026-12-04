// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// package import: the package PendingHandshake below names KeyAgreementPurpose.
package import Keys

// package: Swift Build's Darwin prelink localizes internal type descriptors that
// release cross-module optimization references; `package` keeps them linkable.
/// Both pending secret owners are destroyed together after successful finish.
package struct PendingHandshake<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable {
	let state: State
	let ephemeralKey: PrivateKey<Purpose>

	init(
		state: consuming State,
		ephemeralKey: consuming PrivateKey<Purpose>
	) {
		self.state = state
		self.ephemeralKey = ephemeralKey
	}

	func finish(
		pattern: HandshakePattern,
		packet: Span<UInt8>,
		staticKey: borrowing PrivateKey<Purpose>,
		psk: InlineArray<32, UInt8>?
	) throws(HandshakeError) -> Session {
		let peer = PublicKey<Purpose>(bytes: InlineArray { packet[$0] })
		let tag = InlineArray<16, UInt8> { packet[32 + $0] }
		var attempt = state.clone()
		pattern.mixEphemeral(peer, into: &attempt)
		var keyed = try attempt.handshakeDH(ephemeralKey, peer).handshakeDH(staticKey, peer)
		if let psk { keyed = keyed.mixPSK(psk) }
		var empty = MutableSpan<UInt8>()
		return try keyed.handshakeOpen(&empty, tag: tag).finish(role: .initiator)
	}
}
