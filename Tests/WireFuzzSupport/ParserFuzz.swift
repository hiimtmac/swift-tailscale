// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Wire

/// Shared by deterministic Swift Testing replay and the coverage-guided runner.
/// This is test tooling, not part of the application library products.
package enum ParserFuzz {
	/// The parser families see the same arbitrary bytes, including suffixes at eight
	/// alignments. No input bytes are reserved for dispatch or length metadata.
	package static func exercise(_ input: Span<UInt8>) {
		let bounded = input.extracting(..<min(input.count, 65_535))
		derpHandshake(bounded)
		derpHTTP(bounded)
		control(bounded)
		controlNoise(bounded)
		checkedJSONIntegers(bounded)
		for offset in 0...min(7, bounded.count) {
			let bytes = bounded.extracting(offset...)
			routingDestination(bytes)
			dataplane(bytes)
			ipv4(bytes)
			ipv6(bytes)
			udp(bytes)
			tcp(bytes)
			tcpOptions(bytes.extracting(..<min(bytes.count, 40)))
			icmpv4(bytes)
			icmpv6(bytes)
			tunnel(bytes)
			derp(bytes)
			disco(bytes)
			stun(bytes)
			portMapping(bytes)
			tailnetLock(bytes)
			json(bytes)
		}
	}

	// Deliberately narrow, independent byte arithmetic: no RawSpan loads and no
	// production checksum accumulator, so sanitizer success is not our only oracle.
	static func word(
		_ bytes: Span<UInt8>,
		_ offset: Int
	) -> UInt16 {
		UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
	}

	static func dword(
		_ bytes: Span<UInt8>,
		_ offset: Int
	) -> UInt32 {
		UInt32(word(bytes, offset)) << 16 | UInt32(word(bytes, offset + 2))
	}

	static func equal(
		_ left: Span<UInt8>,
		_ right: Span<UInt8>
	) {
		precondition(left.count == right.count)
		for i in left.indices { precondition(left[i] == right[i]) }
	}

	static func checksum(
		_ bytes: Span<UInt8>,
		skipping: Int = -2,
		pseudo: UInt64 = 0
	) -> UInt16 {
		var sum = pseudo
		for i in stride(from: 0, to: bytes.count, by: 2) where i != skipping {
			sum += UInt64(bytes[i]) << 8
			if i + 1 < bytes.count { sum += UInt64(bytes[i + 1]) }
		}
		while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
		return ~UInt16(sum)
	}
}
