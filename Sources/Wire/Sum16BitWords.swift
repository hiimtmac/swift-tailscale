// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Internet checksum accumulator. Each added span independently pads an odd
/// final byte with zero; split a continuous byte stream only at even offsets.
/// Results are numeric network-order words, ready for big-endian serialization.
@usableFromInline
package struct Sum16BitWords: Sendable {
	@usableFromInline
	var sum: UInt64 = 0

	@inlinable
	package init() {}

	/// End-around carry: overflow wraps back into the low bit, rather than being
	/// discarded. This works for any number of additions, including all-ones data.
	mutating func addWord(_ word: UInt64) {
		let (partial, carry) = sum.addingReportingOverflow(word)
		sum = partial + (carry ? 1 : 0)
	}

	package mutating func add(_ bytes: Span<UInt8>) {
		// Accumulate in a local eight-byte value, then write back once. Keeping
		// self's storage out of the read loop removes repeated state loads in the
		// cross-module entry point.
		var accumulated = self
		let raw = bytes.bytes
		var offset = 0
		let end = bytes.count - bytes.count % 8
		while offset < end {
			accumulated.addWord(raw.load(fromByteOffset: offset, as: UInt64.self).bigEndian)
			offset += 8
		}
		if bytes.count - offset >= 4 {
			accumulated.addWord(UInt64(raw.load(fromByteOffset: offset, as: UInt32.self).bigEndian))
			offset += 4
		}
		if bytes.count - offset >= 2 {
			accumulated.addWord(UInt64(raw.load(fromByteOffset: offset, as: UInt16.self).bigEndian))
			offset += 2
		}
		if offset < bytes.count { accumulated.addWord(UInt64(bytes[offset]) << 8) }
		self = accumulated
	}

	/// Adds packet payload bytes with the same result as `add(_:)`. From 192
	/// bytes, a vectorized native-order loop is several times faster; below
	/// that, its setup costs more than the scalar loop. Headers keep `add(_:)`,
	/// which a size branch measurably slowed.
	package mutating func addPayload(_ bytes: Span<UInt8>) {
		if bytes.count < 192 {
			add(bytes)
		} else {
			addNativeOrder(bytes)
		}
	}

	/// The one's-complement sum is byte-order independent (RFC 1071 §2(B)).
	/// Summing native 32-bit words without carries lets the loop vectorize; one
	/// fold and byte swap then yield the network-order 16-bit sum.
	private mutating func addNativeOrder(_ bytes: Span<UInt8>) {
		let raw = bytes.bytes
		let words = bytes.count / 4
		var native: UInt64 = 0
		var start = 0
		while start < words {
			// At most 2^32 words below 2^32 each cannot overflow 64 bits.
			// Int is 32 bits on Wasm: UInt32.max cannot be converted to it.
			// On 32-bit targets words <= Int.max / 4, so this is one chunk;
			// on 64-bit targets clamping preserves the original vectorized loop.
			let end = min(words, start + Int(clamping: UInt32.max))
			var chunk: UInt64 = 0
			for index in start..<end {
				chunk &+= UInt64(raw.load(fromByteOffset: index &* 4, as: UInt32.self))
			}
			let (partial, carry) = native.addingReportingOverflow(chunk)
			native = partial &+ (carry ? 1 : 0)
			start = end
		}
		var offset = words * 4
		if bytes.count - offset >= 2 {
			native &+= UInt64(raw.load(fromByteOffset: offset, as: UInt16.self))
			offset += 2
		}
		// An odd final byte is the first byte of a zero-padded word.
		if offset < bytes.count { native &+= UInt64(UInt16(littleEndian: UInt16(bytes[offset]))) }
		// Four end-around folds bound any 64-bit value to 16 bits.
		var folded = (native >> 32) &+ (native & 0xffff_ffff)
		folded = (folded >> 32) &+ (folded & 0xffff_ffff)
		folded = (folded >> 16) &+ (folded & 0xffff)
		folded = (folded >> 16) &+ (folded & 0xffff)
		addWord(UInt64(UInt16(bigEndian: UInt16(truncatingIfNeeded: folded))))
	}

	package var onesComplement: UInt16 {
		let first = (sum >> 48) + ((sum >> 32) & 0xffff) + ((sum >> 16) & 0xffff) + (sum & 0xffff)
		let second = (first >> 16) + (first & 0xffff)
		return ~UInt16((second >> 16) + (second & 0xffff))
	}

	/// UDP reserves zero to mean an omitted checksum, so transmit all ones instead.
	package var onesComplementWithNoZero: UInt16 {
		let result = onesComplement
		return result == 0 ? .max : result
	}

	static func pseudoHeaderIPv4(
		source: InlineArray<4, UInt8>,
		destination: InlineArray<4, UInt8>,
		protocolNumber: UInt8,
		length: UInt16
	) -> Self {
		var result = Self()
		result.add(source.span)
		result.add(destination.span)
		result.addWord(UInt64(protocolNumber))
		result.addWord(UInt64(length))
		return result
	}

	static func pseudoHeaderIPv6(
		source: InlineArray<16, UInt8>,
		destination: InlineArray<16, UInt8>,
		nextHeader: UInt8,
		length: UInt32
	) -> Self {
		var result = Self()
		result.add(source.span)
		result.add(destination.span)
		result.addWord(UInt64(nextHeader))
		result.addWord(UInt64(length))
		return result
	}
}
