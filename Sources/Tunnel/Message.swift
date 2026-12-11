// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Structural decoding only: success does not authenticate a peer or payload.
///
/// Fixed messages are owned inline snapshots, so mutation needs no borrowed
/// mutable view. Transport copies only its header, independent of payload size.
/// Like Rust's Message and Go's unmarshal routines, this preserves reserved
/// bytes. Receive dispatch must reject nonzero reserved bytes, as Go does, and
/// require a transport authentication tag before attempting decryption.
@usableFromInline
package enum Message: Sendable {
	case handshakeInitiation(HandshakeInitiation)
	case handshakeResponse(HandshakeResponse)
	case cookieReply(CookieReply)
	case transportDataHeader(TransportDataHeader)
	/// tailscale/wireguard-go's hybrid sizes of the two handshake messages.
	case hybridHandshakeInitiation(HybridHandshakeInitiation)
	case hybridHandshakeResponse(HybridHandshakeResponse)

	package init(_ bytes: Span<UInt8>) throws(MessageError) {
		guard !bytes.isEmpty else { throw .empty }
		guard let type = MessageType(rawValue: bytes[0]) else { throw .invalidType(bytes[0]) }
		switch type {
		case .handshakeInitiation where bytes.count == HybridHandshakeInitiation.size:
			self = .hybridHandshakeInitiation(HybridHandshakeInitiation(validated: bytes))
			return
		case .handshakeResponse where bytes.count == HybridHandshakeResponse.size:
			self = .hybridHandshakeResponse(HybridHandshakeResponse(validated: bytes))
			return
		default: break
		}
		let size = type.encodedSize
		guard type == .transportData ? bytes.count >= size : bytes.count == size else {
			throw .invalidLength(expected: size, actual: bytes.count)
		}
		switch type {
		case .handshakeInitiation: self = .handshakeInitiation(HandshakeInitiation(validated: bytes))
		case .handshakeResponse: self = .handshakeResponse(HandshakeResponse(validated: bytes))
		case .cookieReply: self = .cookieReply(CookieReply(validated: bytes))
		case .transportData: self = .transportDataHeader(TransportDataHeader(validated: bytes))
		}
	}

	package var messageType: MessageType {
		switch self {
		case .handshakeInitiation, .hybridHandshakeInitiation: .handshakeInitiation
		case .handshakeResponse, .hybridHandshakeResponse: .handshakeResponse
		case .cookieReply: .cookieReply
		case .transportDataHeader: .transportData
		}
	}

	@inlinable
	package var receiverID: SessionID? {
		switch self {
		case .handshakeInitiation, .hybridHandshakeInitiation: nil
		case .handshakeResponse(let value): value.receiverID
		case .hybridHandshakeResponse(let value): value.receiverID
		case .cookieReply(let value): value.receiverID
		case .transportDataHeader(let value): value.receiverID
		}
	}

	/// Transport writes only its 16-byte header, never the caller's payload.
	package var encodedSize: Int {
		switch self {
		case .hybridHandshakeInitiation: HybridHandshakeInitiation.size
		case .hybridHandshakeResponse: HybridHandshakeResponse.size
		default: messageType.encodedSize
		}
	}

	/// Appends the wire representation; insufficient capacity leaves output unchanged.
	package func write(to output: inout OutputSpan<UInt8>) throws(MessageError) {
		guard output.freeCapacity >= encodedSize else {
			throw .insufficientCapacity(required: encodedSize, available: output.freeCapacity)
		}
		switch self {
		case .handshakeInitiation(let value): value.append(to: &output)
		case .handshakeResponse(let value): value.append(to: &output)
		case .cookieReply(let value): value.append(to: &output)
		case .transportDataHeader(let value): value.append(to: &output)
		case .hybridHandshakeInitiation(let value): value.append(to: &output)
		case .hybridHandshakeResponse(let value): value.append(to: &output)
		}
	}
}

extension OutputSpan where Element == UInt8 {
	mutating func appendBytes(_ bytes: Span<UInt8>) {
		for i in bytes.indices { append(bytes[i]) }
	}

	mutating func appendLittleEndian(_ value: UInt32) {
		append(UInt8(truncatingIfNeeded: value))
		append(UInt8(truncatingIfNeeded: value >> 8))
		append(UInt8(truncatingIfNeeded: value >> 16))
		append(UInt8(value >> 24))
	}
}
