// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Structural access to bytes outside the encrypted wrapper. Construction does
/// not authenticate anything: production callers must first verify the NaCl box.
/// Unknown types stay inspectable, as in Rust; only the three implemented types
/// can be interpreted. Go's bounded forward-compatible receive rules apply.
package struct Plaintext: ~Escapable {
	package let bytes: Span<UInt8>

	@_lifetime(copy bytes)
	package init(_ bytes: Span<UInt8>) throws(WireError) {
		guard bytes.count >= 2 else { throw .tooShort }
		self.bytes = bytes
	}

	package var rawType: UInt8 { bytes[0] }
	package var type: MessageType? { MessageType(rawValue: rawType) }
	package var version: UInt8 { bytes[1] }

	@_lifetime(copy self)
	package func ping() throws(WireError) -> Ping {
		guard type == .ping else { throw .wrongMessageType }
		return try Ping(body: bytes.extracting(2...))
	}

	package func pong() throws(WireError) -> Pong {
		guard type == .pong else { throw .wrongMessageType }
		return try Pong(body: bytes.extracting(2...))
	}

	@_lifetime(copy self)
	package func callMeMaybe() throws(WireError) -> CallMeMaybe {
		guard type == .callMeMaybe else { throw .wrongMessageType }
		return CallMeMaybe(body: bytes.extracting(2...), version: version)
	}
}
