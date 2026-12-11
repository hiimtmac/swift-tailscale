// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import CryptoPrimitives
import Noise
import RuntimeSupport

/// An exclusively owned bidirectional transport session. Moving it preserves its
/// counters and replay history; copying it would permit nonce reuse, so is forbidden.
package struct BidiSession<C: Clock<Duration>>: ~Copyable, Sendable {
	private var receive: ReceiveSession<C>
	private let sendCipher: ChaCha20Poly1305
	/// Reused encryption scratch; erased after every packet.
	private var scratch: UniqueArray<UInt8>
	private var nonces: NonceGenerator
	package let peerID: SessionID
	package let isInitiator: Bool
	package var expired: Bool { receive.expired }
	package var needsRotation: Bool { isInitiator && receive.needsRotation }
	var cleanupDeadline: Deadline { receive.cleanupDeadline }
	package var localID: SessionID { receive.id }

	package init(
		_ handshake: consuming HandshakeSession,
		clock: C
	) {
		self.init(handshake, epoch: ClockEpoch(clock: clock))
	}

	init(
		_ handshake: consuming HandshakeSession,
		epoch: ClockEpoch<C>
	) {
		let localID = handshake.localID
		let peerID = handshake.peerID
		self = handshake.keys.withDirectionalKeys { first, second, role in
			if role == .initiator {
				BidiSession(
					sendCipher: first,
					receive: ReceiveSession<C>(cipher: second, id: localID, epoch: epoch),
					peerID: peerID,
					isInitiator: true
				)
			} else {
				BidiSession(
					sendCipher: second,
					receive: ReceiveSession<C>(cipher: first, id: localID, epoch: epoch),
					peerID: peerID,
					isInitiator: false
				)
			}
		}
	}

	package init(
		sendCipher: consuming ChaCha20Poly1305,
		receive: consuming ReceiveSession<C>,
		peerID: SessionID,
		isInitiator: Bool
	) {
		nonces = NonceGenerator()
		scratch = UniqueArray()
		self.sendCipher = sendCipher
		self.receive = receive
		self.peerID = peerID
		self.isInitiator = isInitiator
	}

	/// The caller supplies 16 bytes of headroom, plaintext, then 16 bytes of tag
	/// room. Empty plaintext is a keepalive. Rust likewise adds no padding here.
	/// A reserved nonce is never recycled, even if the cipher reports failure.
	package mutating func encrypt(inPlace packet: inout MutableSpan<UInt8>) throws(TransportError) {
		guard packet.count >= 32 else { throw .invalidMessage }
		let counter = nonces.reserveOne()
		let end = packet.count - 16
		let tag: InlineArray<16, UInt8>
		do {
			var payload = packet._mutatingExtracting(16..<end)
			tag = try sendCipher.seal(
				nonce: NonceGenerator.transportNonce(counter),
				authenticating: Span(),
				inPlace: &payload,
				reusing: &scratch
			)
		} catch {
			throw .cipher(error)
		}
		let header = TransportDataHeader(receiverID: peerID, nonce: counter)
		let encoded = InlineArray<16, UInt8>(initializingWith: { header.append(to: &$0) })
		for i in 0..<16 {
			packet[i] = encoded[i]
			packet[end + i] = tag[i]
		}
	}

	package mutating func decrypt(inPlace packet: inout MutableSpan<UInt8>) throws(TransportError) -> Range<Int> {
		try receive.decrypt(inPlace: &packet)
	}

	mutating func rebase(to epoch: ClockEpoch<C>) {
		receive.rebase(to: epoch)
	}

	/// Keep the old receiving direction during rekey, dropping the sending key.
	package consuming func intoReceiveSession() -> ReceiveSession<C> {
		receive
	}
}
