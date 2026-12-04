// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension ICMPv6View {
	/// Includes the address/length pseudo-header and complete message, ignoring
	/// the stored checksum. Construction already checked the UInt32 size limit.
	package func calculateChecksum(
		source: InlineArray<16, UInt8>,
		destination: InlineArray<16, UInt8>
	) -> UInt16 {
		let message = bytes
		var sum = Sum16BitWords.pseudoHeaderIPv6(
			source: source,
			destination: destination,
			nextHeader: 58,
			length: UInt32(message.count)
		)
		sum.add(message.extracting(..<2))
		sum.addPayload(message.extracting(4...))
		return sum.onesComplement
	}

	package func isChecksumValid(
		source: InlineArray<16, UInt8>,
		destination: InlineArray<16, UInt8>
	) -> Bool {
		let message = bytes
		var sum = Sum16BitWords.pseudoHeaderIPv6(
			source: source,
			destination: destination,
			nextHeader: 58,
			length: UInt32(message.count)
		)
		sum.addPayload(message)
		return sum.onesComplement == 0
	}
}
