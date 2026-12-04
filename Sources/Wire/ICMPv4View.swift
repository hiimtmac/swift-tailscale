// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only borrow of a complete ICMPv4 message, including its payload.
/// Checks minimum/exact timestamp lengths, but not checksums or embedded packets.
@usableFromInline
package struct ICMPv4View: ~Escapable {
	// Let consumers optimize checked construction and field reads without copies.
	@usableFromInline let storage: Span<UInt8>

	@_lifetime(copy bytes)
	@inlinable
	package init(_ bytes: Span<UInt8>) throws(ICMPv4Error) {
		guard bytes.count >= 8 else {
			throw .truncated(required: 8, actual: bytes.count)
		}
		if bytes[0] == 13 || bytes[0] == 14, bytes[1] == 0, bytes.count != 20 {
			throw .timestampLength(type: bytes[0], actual: bytes.count)
		}
		storage = bytes
	}

	@inlinable
	package var headerLength: Int {
		(type == 13 || type == 14) && code == 0 ? 20 : 8
	}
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

	package var icmpType: ICMPv4Type {
		switch (type, code) {
		case (0, 0): return .echoReply(echo)
		case (3, 0): return .destinationUnreachable(.network)
		case (3, 1): return .destinationUnreachable(.host)
		case (3, 2): return .destinationUnreachable(.protocolUnreachable)
		case (3, 3): return .destinationUnreachable(.port)
		case (3, 4):
			return .destinationUnreachable(
				.fragmentationNeeded(
					nextHopMTU: storage.bytes.load(fromByteOffset: 6, as: UInt16.self).bigEndian
				)
			)
		case (3, 5): return .destinationUnreachable(.sourceRouteFailed)
		case (3, 6): return .destinationUnreachable(.networkUnknown)
		case (3, 7): return .destinationUnreachable(.hostUnknown)
		case (3, 8): return .destinationUnreachable(.isolated)
		case (3, 9): return .destinationUnreachable(.networkProhibited)
		case (3, 10): return .destinationUnreachable(.hostProhibited)
		case (3, 11): return .destinationUnreachable(.tosNetwork)
		case (3, 12): return .destinationUnreachable(.tosHost)
		case (3, 13): return .destinationUnreachable(.filterProhibited)
		case (3, 14): return .destinationUnreachable(.hostPrecedenceViolation)
		case (3, 15): return .destinationUnreachable(.precedenceCutoff)
		case (5, _):
			if let value = ICMPv4Type.RedirectCode(rawValue: code) {
				return .redirect(code: value, gateway: bytes5to8)
			}
		case (8, 0): return .echoRequest(echo)
		case (11, _):
			if let value = ICMPv4Type.TimeExceededCode(rawValue: code) {
				return .timeExceeded(value)
			}
		case (12, 0): return .parameterProblem(.pointerIndicatesError(storage[4]))
		case (12, 1): return .parameterProblem(.missingRequiredOption)
		case (12, 2): return .parameterProblem(.badLength)
		case (13, 0): return .timestampRequest(timestamp)
		case (14, 0): return .timestampReply(timestamp)
		default: break
		}
		return .unknown(type: type, code: code, bytes5to8: bytes5to8)
	}

	// Only read after the type/code and constructor establish a 20-byte message.
	private var timestamp: ICMPv4Timestamp {
		ICMPv4Timestamp(
			id: storage.bytes.load(fromByteOffset: 4, as: UInt16.self).bigEndian,
			sequence: storage.bytes.load(fromByteOffset: 6, as: UInt16.self).bigEndian,
			originate: storage.bytes.load(fromByteOffset: 8, as: UInt32.self).bigEndian,
			receive: storage.bytes.load(fromByteOffset: 12, as: UInt32.self).bigEndian,
			transmit: storage.bytes.load(fromByteOffset: 16, as: UInt32.self).bigEndian
		)
	}
}
