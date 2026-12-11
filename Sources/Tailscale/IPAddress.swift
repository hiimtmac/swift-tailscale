// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Control

/// A numeric overlay address. Parsing never performs DNS resolution.
///
/// Network.framework also declares an `IPAddress` protocol. In a file that
/// imports both `Network` and `Tailscale`, write `Tailscale::IPAddress`.
public struct IPAddress: Sendable, Hashable, CustomStringConvertible {
	package let raw: BART::IPAddress

	public init(_ text: String) throws(NodeError) {
		do {
			let parsed = try IPAddressText(text)
			guard parsed.zone.isEmpty else { throw NodeError.invalidAddress }
			raw = parsed.address
		} catch {
			throw .invalidAddress
		}
	}

	package init(_ raw: BART::IPAddress) {
		self.raw = raw
	}

	public var isIPv4: Bool { raw.isIPv4 }

	/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as its IPv4 address; any
	/// other address unchanged. Dual-stack servers report IPv4 clients this way.
	var unmapped: IPAddress {
		guard case .v6(let bytes) = raw, (0..<10).allSatisfy({ bytes[$0] == 0 }), bytes[10] == 0xFF,
			bytes[11] == 0xFF
		else { return self }
		return IPAddress(.v4([bytes[12], bytes[13], bytes[14], bytes[15]]))
	}
	/// Network-order bytes for wire encodings such as a SOCKS bound address.
	package var byteCount: Int { raw.byteCount }
	package subscript(byte index: Int) -> UInt8 { raw[index] }
	public var description: String {
		let number = (0..<raw.byteCount).reduce(UInt128(0)) { ($0 << 8) | UInt128(raw[$1]) }
		return IPAddressText(number: number, isIPv4: raw.isIPv4).text
	}
}
