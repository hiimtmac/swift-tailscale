// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension IPv4HeaderView {
	/// Covers only the header, including options. Ignores the stored checksum.
	package func calculateChecksum() -> UInt16 {
		let header = bytes
		var sum = Sum16BitWords()
		sum.add(header.extracting(..<10))
		sum.add(header.extracting(12...))
		return sum.onesComplement
	}

	package var isChecksumValid: Bool {
		var sum = Sum16BitWords()
		sum.add(bytes)
		return sum.onesComplement == 0
	}
}
