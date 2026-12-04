// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension ICMPv4View {
	/// Includes the complete message; the stored checksum is ignored.
	package func calculateChecksum() -> UInt16 {
		let message = bytes
		var sum = Sum16BitWords()
		sum.add(message.extracting(..<2))
		sum.addPayload(message.extracting(4...))
		return sum.onesComplement
	}

	package var isChecksumValid: Bool {
		var sum = Sum16BitWords()
		sum.addPayload(bytes)
		return sum.onesComplement == 0
	}
}
