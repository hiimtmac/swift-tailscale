// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Compatibility

/// A uniquely owned packet with room for a WireGuard header and tag.
/// Decryption changes the visible range without moving its plaintext.
@usableFromInline
package struct Packet: ~Copyable, Sendable {
	@usableFromInline
	var storage: UniqueArray<UInt8>
	@usableFromInline
	var range: Range<Int>

	package init(_ bytes: Span<UInt8>) {
		storage = UniqueArray(capacity: bytes.count + 32)
		storage.edit { $0.append(repeating: 0, count: 16) }
		storage.append(copying: bytes)
		storage.edit { $0.append(repeating: 0, count: 16) }
		range = 16..<(16 + bytes.count)
	}

	/// Initialize exactly `count` payload bytes in their final owned storage.
	/// The scoped output excludes framing. UniqueArray checks writes, and the
	/// initializer requires the full count before exposing the payload range.
	/// Avoids intermediate TCP buffers and their copies.
	/// Expose the body so callers can specialize the typed error and output
	/// closure without runtime generic bookkeeping.
	@inlinable
	package init<E: Error>(
		count: Int,
		initializingWith body: (inout OutputSpan<UInt8>) throws(E) -> Void
	) throws(E) {
		precondition(count >= 0 && count <= Int.max - 32)
		storage = UniqueArray(capacity: count + 32)
		storage.edit { $0.append(repeating: 0, count: 16) }
		try storage.append(addingCount: count, initializingWith: body)
		precondition(storage.count == count + 16, "Packet payload must be fully initialized")
		storage.edit { $0.append(repeating: 0, count: 16) }
		range = 16..<(16 + count)
	}

	private init() {
		storage = UniqueArray()
		range = 0..<0
	}

	/// Move a batch entry, leaving an allocation-free empty placeholder.
	package static func take(from packet: inout Packet) -> Packet {
		exchange(&packet, with: Packet())
	}

	@inlinable
	package var count: Int { range.count }
	package var bytes: Span<UInt8> {
		@_lifetime(borrow self)
		get { storage.span.extracting(range) }
	}

	/// Adjust the payload, zeroing newly exposed bytes and retaining framing room.
	/// Shrink/grow must never expose old plaintext or authentication tags.
	package mutating func resize(to count: Int) {
		precondition(count >= 0)
		let end = range.lowerBound + count
		let growth = end + 16 - storage.count
		if growth > 0 {
			storage.reserveCapacity(end + 16)
			storage.edit { $0.append(repeating: 0, count: growth) }
		}
		if end > range.upperBound {
			for index in range.upperBound..<end { storage[index] = 0 }
		}
		range = range.lowerBound..<end
	}

	/// Strip an already-validated framing prefix without moving the payload.
	package mutating func removeFirst(_ count: Int) {
		precondition(count >= 0 && count <= range.count)
		range = (range.lowerBound + count)..<range.upperBound
	}

	/// A hybrid initiation marked as a retry (``HandshakeRetry``).
	package var isMarkedHybridRetry: Bool { HandshakeRetry.isMarkedHybridInitiation(bytes) }

	/// An independently owned copy of the payload.
	package func copy() -> Packet { Packet(bytes) }

	/// Writes a handshake packet's MAC1 and MAC2 trailer, returning MAC1.
	@discardableResult
	mutating func writeMACs<C>(with cookies: borrowing MACSender<C>) -> InlineArray<16, UInt8> {
		var storageBytes = storage.mutableSpan
		var bytes = storageBytes._mutatingExtracting(range)
		return cookies.writeMACs(to: &bytes)
	}

	func messageForReceive() -> Message? {
		let bytes = self.bytes
		// The retry bit (HandshakeRetry) is the only reserved bit accepted, and
		// only on handshake messages, which tailscale/wireguard-go sets it on.
		guard bytes.count >= 4, bytes[1] == 0, bytes[2] == 0,
			bytes[3] == 0 || (bytes[3] == 0x80 && bytes[0] <= MessageType.handshakeResponse.rawValue),
			let message = try? Message(bytes)
		else { return nil }
		if message.messageType == .transportData, bytes.count < 32 { return nil }
		return message
	}

	mutating func encrypt<C>(using session: inout Session<C>) throws(TransportError) {
		let framed = (range.lowerBound - 16)..<(range.upperBound + 16)
		do {
			var storageBytes = storage.mutableSpan
			var bytes = storageBytes._mutatingExtracting(framed)
			try session.encrypt(inPlace: &bytes)
		}
		range = framed
	}

	mutating func decrypt<C>(using session: inout Session<C>) throws(TransportError) {
		let offset = range.lowerBound
		let plaintext: Range<Int>
		do {
			var storageBytes = storage.mutableSpan
			var bytes = storageBytes._mutatingExtracting(range)
			plaintext = try session.decrypt(inPlace: &bytes, scheduleKeepalive: false)
		}
		range = (offset + plaintext.lowerBound)..<(offset + plaintext.upperBound)
	}

	mutating func confirm<C>(using handshake: inout Handshake<C>) throws(TransportError) -> BidiSession<C> {
		let end = range.upperBound - 16
		let start = range.lowerBound + 16
		let session: BidiSession<C>
		do {
			var storageBytes = storage.mutableSpan
			var bytes = storageBytes._mutatingExtracting(range)
			session = try handshake.confirm(inPlace: &bytes)
		}
		range = start..<end
		return session
	}
}
