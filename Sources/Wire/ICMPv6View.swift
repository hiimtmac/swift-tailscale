// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only borrow of a complete ICMPv6 message, including its payload.
/// Validates message length, not the checksum or type-specific payload contents.
@usableFromInline
package struct ICMPv6View: ~Escapable {
	// Let consumers optimize checked construction and field reads without copies.
	@usableFromInline let storage: Span<UInt8>

	@_lifetime(copy bytes)
	@inlinable
	package init(_ bytes: Span<UInt8>) throws(ICMPv6Error) {
		try Self.validateLength(UInt64(bytes.count))
		storage = bytes
	}

	/// Kept separate so the >4 GiB boundary can be tested without invalid memory.
	@inlinable
	package static func validateLength(_ count: UInt64) throws(ICMPv6Error) {
		guard count >= 8 else { throw .truncated(required: 8, actual: Int(count)) }
		guard count <= UInt64(UInt32.max) else { throw .tooLong(actual: count) }
	}

	@inlinable
	package var headerLength: Int { 8 }
	@inlinable
	package var bytes: Span<UInt8> {
		@_lifetime(copy self)
		get { storage }
	}
	@inlinable
	package var payload: Span<UInt8> {
		@_lifetime(copy self)
		get { storage.extracting(headerLength...) }
	}
	@inlinable
	package var type: UInt8 { storage[0] }
	@inlinable
	package var code: UInt8 { storage[1] }
	/// The checksum claim on the wire; construction does not verify it.
	@inlinable
	package var checksum: UInt16 {
		storage.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian
	}
	@inlinable
	package var bytes5to8: InlineArray<4, UInt8> {
		[storage[4], storage[5], storage[6], storage[7]]
	}
	private var echo: ICMPEchoHeader {
		ICMPEchoHeader(
			id: storage.bytes.load(fromByteOffset: 4, as: UInt16.self).bigEndian,
			sequence: storage.bytes.load(fromByteOffset: 6, as: UInt16.self).bigEndian
		)
	}

	package var icmpType: ICMPv6Type {
		switch (type, code) {
		case (1, _):
			if let value = ICMPv6Type.DestinationUnreachableCode(rawValue: code) {
				return .destinationUnreachable(value)
			}
		case (2, 0): return .packetTooBig(mtu: word)
		case (3, _):
			if let value = ICMPv6Type.TimeExceededCode(rawValue: code) {
				return .timeExceeded(value)
			}
		case (4, _):
			if let value = ICMPv6Type.ParameterProblemCode(rawValue: code) {
				return .parameterProblem(code: value, pointer: word)
			}
		case (128, 0): return .echoRequest(echo)
		case (129, 0): return .echoReply(echo)
		case (135, 0): return .neighborSolicitation
		case (136, 0):
			return .neighborAdvertisement(
				router: storage[4] & 0x80 != 0,
				solicited: storage[4] & 0x40 != 0,
				override: storage[4] & 0x20 != 0
			)
		default: break
		}
		return .unknown(type: type, code: code, bytes5to8: bytes5to8)
	}

	private var word: UInt32 {
		storage.bytes.load(fromByteOffset: 4, as: UInt32.self).bigEndian
	}
}
