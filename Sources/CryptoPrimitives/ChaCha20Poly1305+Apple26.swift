// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Apple 26 fallback for ChaCha20Poly1305: CryptoKit's span-based in-place
// `ChaChaPoly` API and Foundation's `InlineArray: ContiguousBytes` conformance
// are Apple 27. Linux and Apple 27+ runtimes never take this path.

package import Crypto
import PlatformFoundation

extension SymmetricKey {
	/// Foundation's `InlineArray: ContiguousBytes` conformance is Apple 27 only
	/// (always available elsewhere). Linux and Apple 27+ runtimes pass the inline
	/// bytes unchanged; an Apple 26 runtime imports a copy cleared before release.
	package init<let count: Int>(inlineBytes bytes: InlineArray<count, UInt8>) {
		if #available(anyAppleOS 27, *) {
			self.init(data: bytes)
		} else {
			self.init(copyingInlineBytes: bytes)
		}
	}

	/// The Apple 26 runtime path of ``init(inlineBytes:)``, reachable from tests.
	/// Out of line so it does not enlarge the native path it branches from.
	@inline(never)
	init<let count: Int>(copyingInlineBytes bytes: InlineArray<count, UInt8>) {
		var copy = Apple26CryptoBytes.array(bytes.span)
		defer { NaClScratch.clear(copy.mutableSpan) }
		self.init(data: copy)
	}
}

/// Copies for the Apple 26 `DataProtocol` CryptoKit API. Apple 27+ runtimes
/// use the allocation-free in-place path.
enum Apple26CryptoBytes {
	/// Allocates for any nonempty `source`.
	static func array(_ source: Span<UInt8>) -> [UInt8] {
		var result = [UInt8](repeating: 0, count: source.count)
		for index in source.indices { result[index] = source[index] }
		return result
	}

	/// `Data` stores up to 14 bytes inline, so nonces and empty or short AAD
	/// do not allocate; a longer copy allocates once, as an array would.
	static func data(_ source: Span<UInt8>) -> Data {
		var result = Data(count: source.count)
		do {
			var bytes = result.mutableSpan
			for index in source.indices { bytes[index] = source[index] }
		}
		return result
	}

	/// Copies `count` bytes starting at `offset` of `source` into `destination`.
	static func publish(
		_ source: Span<UInt8>,
		from offset: Int,
		into destination: inout MutableSpan<UInt8>
	) {
		precondition(offset >= 0 && source.count - offset >= destination.count)
		for index in destination.indices { destination[index] = source[offset + index] }
	}
}

extension ChaCha20Poly1305 {
	/// Seals through the Apple 26 allocating API, writing `bytes` only after
	/// sealing succeeds. The plaintext copy is cleared. Out of line so the
	/// per-packet native path keeps its inlining.
	@inline(never)
	func sealScratchApple26(
		key: SymmetricKey,
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		_ bytes: inout MutableSpan<UInt8>
	) throws(AEADError) -> InlineArray<16, UInt8> {
		var plaintext = Apple26CryptoBytes.array(bytes.span)
		defer { NaClScratch.clear(plaintext.mutableSpan) }
		let combined: Data
		do {
			let box = try ChaChaPoly.seal(
				plaintext,
				using: key,
				nonce: ChaChaPoly.Nonce(data: Apple26CryptoBytes.data(nonce.span)),
				authenticating: Apple26CryptoBytes.data(aad)
			)
			// nonce ‖ ciphertext ‖ tag, read in place through its span.
			combined = box.combined
		} catch {
			throw .encryptionFailed
		}
		precondition(combined.count == 12 + bytes.count + 16)
		let output = combined.span
		Apple26CryptoBytes.publish(output, from: 12, into: &bytes)
		return InlineArray { output[12 + bytes.count + $0] }
	}

	/// Opens through the Apple 26 allocating API, writing `bytes` only after
	/// authentication succeeds. Plaintext copies are cleared. Out of line so
	/// the per-packet native path keeps its inlining.
	@inline(never)
	func openScratchApple26(
		key: SymmetricKey,
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		_ bytes: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) {
		// One input buffer, nonce ‖ ciphertext ‖ tag, instead of three.
		let count = bytes.count
		var combined = Data(count: 12 + count + 16)
		do {
			var input = combined.mutableSpan
			for index in 0..<12 { input[index] = nonce[index] }
			for index in 0..<count { input[12 + index] = bytes[index] }
			for index in 0..<16 { input[12 + count + index] = tag[index] }
		}
		var opened: Data
		do {
			let box = try ChaChaPoly.SealedBox(combined: combined)
			opened = try ChaChaPoly.open(box, using: key, authenticating: Apple26CryptoBytes.data(aad))
		} catch {
			throw .authenticationFailed
		}
		defer { opened.resetBytes(in: opened.startIndex..<opened.endIndex) }
		// Published in place from the opened `Data`, which the reset above clears.
		Apple26CryptoBytes.publish(opened.span, from: 0, into: &bytes)
	}
}
