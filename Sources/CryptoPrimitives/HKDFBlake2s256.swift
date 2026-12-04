// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// RFC 5869 extract/expand with the hash required by tailscale-rs v0.7.1 Noise.

/// Owns an extracted pseudorandom key for HKDF-BLAKE2s-256 expansion.
/// Avoids implicit copies, but does not promise secure erasure of secret state.
package struct HKDFBlake2s256: ~Copyable, Sendable {
	private let pseudorandomKey: InlineArray<32, UInt8>

	/// HKDF-Extract. Empty salt is equivalent to the RFC's default 32 zero bytes.
	package init(
		salt: Span<UInt8> = Span(),
		inputKeyMaterial: Span<UInt8>
	) {
		pseudorandomKey = HMACBlake2s256.authenticate(inputKeyMaterial, key: salt)
	}

	/// HKDF-Expand. Noise uses empty info and 32, 64, or 96 output bytes.
	/// Rejects more than 255 digest blocks before modifying the destination.
	/// The caller owns the destination and is responsible for its secret lifetime.
	package func expand(
		info: Span<UInt8> = Span(),
		into output: inout MutableSpan<UInt8>
	) throws(HKDFError) {
		guard output.count <= 255 * 32 else { throw .outputTooLong }
		var previous = InlineArray<32, UInt8>(repeating: 0)
		var offset = 0
		var block = 1
		while offset < output.count {
			var hmac = HMACBlake2s256(key: pseudorandomKey.span)
			if offset > 0 { hmac.update(previous.span) }
			hmac.update(info)
			let counter: InlineArray<1, UInt8> = [UInt8(block)]
			hmac.update(counter.span)
			previous = hmac.finalize()
			let count = min(32, output.count - offset)
			for i in 0..<count { output[offset + i] = previous[i] }
			offset += count
			block += 1
		}
	}
}
