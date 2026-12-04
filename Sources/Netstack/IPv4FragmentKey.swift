// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART

/// Identifies one IPv4 datagram (RFC 791 §2.3). Addresses are packed into
/// integers: comparing `IPAddress` values calls across modules, and the
/// reassembly table compares keys for every fragment (`netstack.reassemble32`).
struct IPv4FragmentKey: Equatable {
	/// The source address, most significant byte first.
	let source: UInt32
	let destination: UInt32
	let identification: UInt16
	let protocolNumber: UInt8

	init(
		source: IPAddress,
		destination: IPAddress,
		identification: UInt16,
		protocolNumber: UInt8
	) {
		self.source = Self.packed(source)
		self.destination = Self.packed(destination)
		self.identification = identification
		self.protocolNumber = protocolNumber
	}

	init(_ header: StackIPHeader) {
		self.init(
			source: header.source,
			destination: header.destination,
			identification: header.identification,
			protocolNumber: header.protocolNumber
		)
	}

	private static func packed(_ address: IPAddress) -> UInt32 {
		guard case .v4(let bytes) = address else { preconditionFailure("IPv4 fragments have IPv4 addresses") }
		return UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16 | UInt32(bytes[2]) << 8 | UInt32(bytes[3])
	}
}
