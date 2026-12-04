// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import CryptoPrimitives
package import RuntimeSupport

/// One receiving key, ID, replay history and clock-domain lifetime.
package struct ReceiveSession<C: Clock<Duration>>: ~Copyable, Sendable {
	private let cipher: ChaCha20Poly1305
	private var window = ReplayWindow()
	/// Reused decryption scratch; erased after every packet.
	private var scratch = UniqueArray<UInt8>()
	package let id: SessionID
	// Lifetimes are offsets from `epoch`: frozen `Duration` arithmetic on the
	// per-packet expiry check and the per-peer deadline scan (see `Deadline`).
	private(set) var epoch: ClockEpoch<C>
	private(set) var createdOffset: Duration
	package var createdAt: C.Instant { epoch.instant(at: createdOffset) }
	// WireGuard's RejectAfterTime (180 s) and RekeyAfterTime (120 s).
	package var expiry: C.Instant { epoch.instant(at: createdOffset + .seconds(180)) }
	var needsRotation: Bool { epoch.now > createdOffset + .seconds(120) }
	package var expired: Bool { epoch.now > createdOffset + .seconds(180) }
	var cleanupDeadline: Deadline {
		Deadline(start: createdOffset + .seconds(180), end: createdOffset + .seconds(185))
	}

	package init(
		cipher: consuming ChaCha20Poly1305,
		id: SessionID,
		clock: C
	) {
		self.init(cipher: cipher, id: id, epoch: ClockEpoch(clock: clock))
	}

	init(
		cipher: consuming ChaCha20Poly1305,
		id: SessionID,
		epoch: ClockEpoch<C>
	) {
		self.epoch = epoch
		createdOffset = epoch.now
		self.cipher = cipher
		self.id = id
	}

	/// Re-expresses the lifetime against `other`, so deadlines compare with those of
	/// the session that adopts this one. Runs once per activation, not per query.
	mutating func rebase(to other: ClockEpoch<C>) {
		guard other.origin != epoch.origin else { return }
		createdOffset = other.offset(of: createdAt)
		epoch = other
	}

	/// Authenticate in place and return the plaintext's range within the caller's
	/// buffer. Header/tag remain in their slots; no compaction or buffer allocation
	/// is needed here. Every failure preserves both bytes and replay history.
	/// Reserved-byte receive policy is enforced by the endpoint's receive gate.
	package mutating func decrypt(inPlace packet: inout MutableSpan<UInt8>) throws(TransportError) -> Range<Int> {
		guard packet.count >= 32, packet[0] == MessageType.transportData.rawValue else {
			throw .invalidMessage
		}
		let header = TransportDataHeader(validated: packet.span)
		guard header.receiverID == id else { throw .wrongReceiver }
		guard window.check(header.nonce) else { throw .replayedCounter }
		let end = packet.count - 16
		let tag = InlineArray<16, UInt8> { packet[end + $0] }
		do {
			var payload = packet._mutatingExtracting(16..<end)
			try cipher.open(
				nonce: NonceGenerator.transportNonce(header.nonce),
				authenticating: Span(),
				inPlace: &payload,
				tag: tag,
				reusing: &scratch
			)
		} catch {
			throw .cipher(error)
		}
		window.set(header.nonce)
		return 16..<end
	}
}
