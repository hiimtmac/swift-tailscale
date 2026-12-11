// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// NaCl secretbox construction; compatible with RustCrypto crypto_secretbox 0.1.1.

/// Stateless, package-only NaCl secretbox. The first 32 stream bytes form the
/// one-time MAC key; encryption starts at byte 32, including within block zero.
/// The 16-byte tag precedes ciphertext. No AAD or other Salsa variants.
package enum XSalsa20Poly1305 {
	package static func seal(
		_ message: Span<UInt8>,
		key: Span<UInt8>,
		nonce: InlineArray<24, UInt8>
	) -> [UInt8] {
		precondition(message.count <= Int.max - 16)
		var subkey = InlineArray<32, UInt8>(repeating: 0)
		var first = InlineArray<64, UInt8>(repeating: 0)
		defer {
			NaClScratch.clear(subkey.mutableSpan)
			NaClScratch.clear(first.mutableSpan)
		}
		Salsa20.derive(key: key, input: nonce.span.extracting(..<16), into: &subkey)
		var state = Salsa20.state(key: subkey.span, nonce: nonce.span.extracting(16...))
		defer { NaClScratch.clear(state.mutableSpan) }
		Salsa20.block(state: &state, counter: 0, into: &first)
		var output = [UInt8](repeating: 0, count: message.count + 16)
		do {
			var destination = output.mutableSpan
			var ciphertext = destination._mutatingExtracting(16...)
			xor(message, state: &state, first: first.span, into: &ciphertext)
		}
		let tag = Poly1305.authenticate(
			output.span.extracting(16...),
			key: first.span.extracting(..<32)
		)
		for i in 0..<16 { output[i] = tag[i] }
		return output
	}

	package static func open(
		_ box: Span<UInt8>,
		key: Span<UInt8>,
		nonce: InlineArray<24, UInt8>
	) throws(AEADError) -> [UInt8] {
		guard box.count >= 16 else { throw .authenticationFailed }
		var subkey = InlineArray<32, UInt8>(repeating: 0)
		var first = InlineArray<64, UInt8>(repeating: 0)
		defer {
			NaClScratch.clear(subkey.mutableSpan)
			NaClScratch.clear(first.mutableSpan)
		}
		Salsa20.derive(key: key, input: nonce.span.extracting(..<16), into: &subkey)
		var state = Salsa20.state(key: subkey.span, nonce: nonce.span.extracting(16...))
		defer { NaClScratch.clear(state.mutableSpan) }
		Salsa20.block(state: &state, counter: 0, into: &first)
		let ciphertext = box.extracting(16...)
		let tag = Poly1305.authenticate(ciphertext, key: first.span.extracting(..<32))
		guard authenticates(tag.span, box.extracting(..<16)) else { throw .authenticationFailed }
		// Do not allocate, decrypt or publish any plaintext before authentication.
		var output = [UInt8](repeating: 0, count: ciphertext.count)
		do {
			var destination = output.mutableSpan
			xor(ciphertext, state: &state, first: first.span, into: &destination)
		}
		return output
	}

	private static func authenticates(
		_ computed: Span<UInt8>,
		_ received: Span<UInt8>
	) -> Bool {
		var difference: UInt8 = 0
		for i in 0..<16 { difference |= computed[i] ^ received[i] }
		return difference == 0
	}

	private static func xor(
		_ input: Span<UInt8>,
		state: inout InlineArray<16, UInt32>,
		first: Span<UInt8>,
		into output: inout MutableSpan<UInt8>
	) {
		let prefix = min(input.count, 32)
		for i in 0..<prefix { output[i] = input[i] ^ first[32 + i] }
		guard prefix < input.count else { return }
		var offset = prefix
		var counter: UInt64 = 1
		var block = InlineArray<64, UInt8>(repeating: 0)
		defer { NaClScratch.clear(block.mutableSpan) }
		while offset < input.count {
			Salsa20.block(state: &state, counter: counter, into: &block)
			let count = min(64, input.count - offset)
			// Equal-sized views establish the bounds once per block, allowing the
			// optimizer to remove repeated checks without unchecked indexing.
			let source = input.extracting(offset..<(offset + count))
			let stream = block.span.extracting(..<count)
			do {
				var destination = output._mutatingExtracting(offset..<(offset + count))
				for i in source.indices { destination[i] = source[i] ^ stream[i] }
			}
			offset += count
			counter += 1
		}
	}
}
