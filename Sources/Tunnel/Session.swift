// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import RuntimeSupport

/// A peer's current sending/receiving keys and the previous receiving keys.
/// The enclosing task owns this value and drives cleanup at nextDispatchRange.
/// Expiry is checked before packet use even if the driver wakes late.
package struct Session<C: Clock<Duration>>: ~Copyable, Sendable {
	private let epoch: ClockEpoch<C>
	private var keepalive: Keepalive<C>
	private var current: BidiSession<C>?
	private var previous: ReceiveSession<C>?

	package init(clock: C) {
		self.init(epoch: ClockEpoch(clock: clock))
	}

	init(epoch: ClockEpoch<C>) {
		self.epoch = epoch
		keepalive = Keepalive(epoch: epoch)
	}

	package var isActive: Bool {
		switch current {
		case .none: false
		case .some(let session): !session.expired
		}
	}
	package var needsRotation: Bool {
		switch current {
		case .none: true
		case .some(let session): session.needsRotation
		}
	}

	var receivingIDs: InlineArray<2, SessionID?> {
		let first: SessionID?
		let second: SessionID?
		switch current {
		case .some(let session): first = session.localID
		case .none: first = nil
		}
		switch previous {
		case .some(let session): second = session.id
		case .none: second = nil
		}
		return [first, second]
	}

	mutating func receivedTransportBatch() {
		keepalive.receivedTransport()
	}

	private var cleanupDeadline: Deadline? {
		switch current {
		case .none: return nil
		case .some(let session):
			switch previous {
			case .none: return session.cleanupDeadline
			case .some(let old):
				let older = old.cleanupDeadline
				let newer = session.cleanupDeadline
				return older.end < newer.end ? older : newer
			}
		}
	}

	/// Offsets from the shared epoch; the peer merges these without conversion.
	var nextDeadline: Deadline? {
		guard let cleanupDeadline else { return keepalive.nextDeadline }
		guard let keepaliveDeadline = keepalive.nextDeadline else { return cleanupDeadline }
		return cleanupDeadline.end < keepaliveDeadline.end ? cleanupDeadline : keepaliveDeadline
	}

	package var nextDispatchRange: TimeRange<C.Instant>? {
		// Not `map(epoch.range)`: that closure boxes the epoch on every call.
		if let nextDeadline { epoch.range(nextDeadline) } else { nil }
	}

	package mutating func sendKeepaliveIfDue() throws(TransportError) -> InlineArray<32, UInt8>? {
		cleanupExpired()
		guard keepalive.takeDue() else { return nil }
		guard current != nil else {
			// Pinned Rust keeps a spent pending handle here, so later receives never
			// rearm passive keepalives. Approved difference W6, described in
			// `Sources/Tunnel/Tunnel.docc/TunnelTimers.md`.
			keepalive.cancel()
			return nil
		}
		var packet = InlineArray<32, UInt8>(repeating: 0)
		do {
			var bytes = packet.mutableSpan
			try current?.encrypt(inPlace: &bytes)
		}
		keepalive.didSendKeepalive()
		return packet
	}

	package mutating func activate(_ handshake: consuming HandshakeSession) {
		activate(BidiSession(handshake, epoch: epoch))
	}

	package mutating func activate(_ next: consuming BidiSession<C>) {
		if let old = current.take(), !old.expired {
			previous = old.intoReceiveSession()
		}
		var next = consume next
		// A session built on another epoch (a test's own clock, for example)
		// compares deadlines with this one's only after rebasing.
		next.rebase(to: epoch)
		current = consume next
	}

	package mutating func deactivate() {
		current = nil
		previous = nil
		keepalive.cancel()
	}

	package mutating func cleanupExpired() {
		if current?.expired == true {
			current = nil
			previous = nil
		}
		if previous?.expired == true { previous = nil }
	}

	package mutating func encrypt(inPlace packet: inout MutableSpan<UInt8>) throws(TransportError) {
		cleanupExpired()
		guard current != nil else { throw .noActiveSession }
		try current?.encrypt(inPlace: &packet)
	}

	package mutating func decrypt(inPlace packet: inout MutableSpan<UInt8>) throws(TransportError) -> Range<Int> {
		try decrypt(inPlace: &packet, scheduleKeepalive: true)
	}

	mutating func decrypt(
		inPlace packet: inout MutableSpan<UInt8>,
		scheduleKeepalive: Bool
	) throws(TransportError) -> Range<Int> {
		cleanupExpired()
		guard current != nil else { throw .noActiveSession }
		guard packet.count >= 32 else { throw .invalidMessage }
		let id = TransportDataHeader(validated: packet.span).receiverID
		let plaintext: Range<Int>
		if current?.localID == id {
			plaintext = try current!.decrypt(inPlace: &packet)
		} else if previous?.id == id {
			plaintext = try previous!.decrypt(inPlace: &packet)
		} else {
			throw .wrongReceiver
		}
		// W4 amended: only data arms the passive keepalive, as Go.
		if scheduleKeepalive, !plaintext.isEmpty { keepalive.receivedTransport() }
		return plaintext
	}
}
