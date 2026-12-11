// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Native adapter for the cipher used by tailscale-rs v0.7.1, crates/net/protocol/ts_noise/src/core.rs.

package import Compatibility

import Crypto

/// A native 256-bit cipher key. Linux Crypto erases its final-owner backing.
/// Nonces are explicit: callers must never reuse a nonce with the same key.
/// Noise's counter/state policy belongs to its protocol layer, not this primitive.
package struct ChaCha20Poly1305: ~Copyable, Sendable {
	private let key: SymmetricKey

	package init(key: InlineArray<32, UInt8>) {
		self.key = SymmetricKey(inlineBytes: key)
	}

	/// Replace plaintext only after native sealing succeeds; return the detached tag.
	package func seal(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		inPlace message: inout MutableSpan<UInt8>
	) throws(AEADError) -> InlineArray<16, UInt8> {
		// The Apple 26 fallback already publishes only after sealing succeeds, so it
		// skips the scratch copy. Always true off Apple, where this folds away.
		guard #available(anyAppleOS 27, *) else {
			return try sealApple26(nonce: nonce, authenticating: aad, &message)
		}
		return try withTemporaryAllocation(of: UInt8.self, capacity: message.count) {
			scratch throws(AEADError) in
			Self.initializeScratch(from: message.span, into: &scratch)
			// Reuse the module's checked, optimization-resistant scratch cleanup.
			defer { NaClScratch.clear(scratch.mutableSpan) }
			var bytes = scratch.mutableSpan
			let tag = try sealScratch(nonce: nonce, authenticating: aad, &bytes)
			// Publish only after native sealing succeeds, preserving failure atomicity.
			Self.publish(scratch.span, into: &message)
			return tag
		}
	}

	/// As `seal(nonce:authenticating:inPlace:)`, with the same failure atomicity
	/// and erasure, but copying through caller-owned storage that keeps its
	/// capacity between calls. Transport packets exceed the 1 KiB stack limit,
	/// so the temporary scratch was a heap allocation per packet: about 2% of
	/// sending CPU in public transfers.
	package func seal(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		inPlace message: inout MutableSpan<UInt8>,
		reusing scratch: inout UniqueArray<UInt8>
	) throws(AEADError) -> InlineArray<16, UInt8> {
		// The Apple 26 fallback already publishes only after sealing succeeds, so it
		// skips the scratch copy. Always true off Apple, where this folds away.
		guard #available(anyAppleOS 27, *) else {
			return try sealApple26(nonce: nonce, authenticating: aad, &message)
		}
		scratch.removeLast(scratch.count)
		scratch.append(copying: message.span)
		let tag: InlineArray<16, UInt8>
		do {
			var bytes = scratch.mutableSpan
			tag = try sealScratch(nonce: nonce, authenticating: aad, &bytes)
		} catch {
			// Explicit on both paths, as scripts/checks/check-nacl-codegen.sh verifies.
			NaClScratch.clear(scratch.mutableSpan)
			scratch.removeLast(scratch.count)
			throw error
		}
		Self.publish(scratch.span, into: &message)
		NaClScratch.clear(scratch.mutableSpan)
		scratch.removeLast(scratch.count)
		return tag
	}

	private func sealScratch(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		_ bytes: inout MutableSpan<UInt8>
	) throws(AEADError) -> InlineArray<16, UInt8> {
		guard #available(anyAppleOS 27, *) else {
			return try sealScratchApple26(key: key, nonce: nonce, authenticating: aad, &bytes)
		}
		return try withTemporaryAllocation(byteCount: 16, alignment: 1) {
			output throws(AEADError) -> InlineArray<16, UInt8> in
			do {
				var raw = bytes.mutableBytes
				try ChaChaPoly.seal(
					inPlace: &raw,
					using: key,
					nonce: ChaChaPoly.Nonce(copying: nonce.span.bytes),
					authenticating: aad.bytes,
					tag: &output
				)
			} catch {
				throw .encryptionFailed
			}
			return output.bytes.load(fromByteOffset: 0, as: InlineArray<16, UInt8>.self)
		}
	}

	/// Authenticate before publishing plaintext. On failure the caller's bytes are unchanged.
	package func open(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		inPlace message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) {
		// The Apple 26 fallback already publishes only after authentication
		// succeeds, so it skips the scratch copy. Always true off Apple.
		guard #available(anyAppleOS 27, *) else {
			return try openApple26(nonce: nonce, authenticating: aad, &message, tag: tag)
		}
		return try withTemporaryAllocation(of: UInt8.self, capacity: message.count) {
			scratch throws(AEADError) in
			Self.initializeScratch(from: message.span, into: &scratch)
			defer { NaClScratch.clear(scratch.mutableSpan) }
			var bytes = scratch.mutableSpan
			try openScratch(nonce: nonce, authenticating: aad, &bytes, tag: tag)
			// The native in-place API need not preserve bytes on rejection. Keeping
			// it in scoped scratch protects the caller on every error and platform.
			Self.publish(scratch.span, into: &message)
		}
	}

	/// As `open(nonce:authenticating:inPlace:tag:)`, with the same failure
	/// atomicity and erasure, copying through reusable caller-owned storage.
	package func open(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		inPlace message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>,
		reusing scratch: inout UniqueArray<UInt8>
	) throws(AEADError) {
		// The Apple 26 fallback already publishes only after authentication
		// succeeds, so it skips the scratch copy. Always true off Apple.
		guard #available(anyAppleOS 27, *) else {
			return try openApple26(nonce: nonce, authenticating: aad, &message, tag: tag)
		}
		scratch.removeLast(scratch.count)
		scratch.append(copying: message.span)
		do {
			var bytes = scratch.mutableSpan
			try openScratch(nonce: nonce, authenticating: aad, &bytes, tag: tag)
		} catch {
			NaClScratch.clear(scratch.mutableSpan)
			scratch.removeLast(scratch.count)
			throw error
		}
		Self.publish(scratch.span, into: &message)
		NaClScratch.clear(scratch.mutableSpan)
		scratch.removeLast(scratch.count)
	}

	private func openScratch(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		_ bytes: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) {
		guard #available(anyAppleOS 27, *) else {
			return try openScratchApple26(key: key, nonce: nonce, authenticating: aad, &bytes, tag: tag)
		}
		do {
			var raw = bytes.mutableBytes
			try ChaChaPoly.open(
				inPlace: &raw,
				using: key,
				nonce: ChaChaPoly.Nonce(copying: nonce.span.bytes),
				authenticating: aad.bytes,
				tag: tag.span.bytes
			)
		} catch {
			throw .authenticationFailed
		}
	}

	// Pass read-only spans by value so the heap-scratch closure does not reload
	// captured inout metadata for every byte. Keep both copies bounds-checked.
	private static func initializeScratch(
		from source: Span<UInt8>,
		into destination: inout OutputSpan<UInt8>
	) {
		for i in source.indices { destination.append(source[i]) }
	}

	private static func publish(
		_ source: Span<UInt8>,
		into destination: inout MutableSpan<UInt8>
	) {
		precondition(source.count == destination.count)
		for i in source.indices { destination[i] = source[i] }
	}

	/// The Apple 26 runtime path, reachable from tests and benchmarks on any runtime.
	package func sealApple26(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		_ bytes: inout MutableSpan<UInt8>
	) throws(AEADError) -> InlineArray<16, UInt8> {
		try sealScratchApple26(key: key, nonce: nonce, authenticating: aad, &bytes)
	}

	/// The Apple 26 runtime path, reachable from tests and benchmarks on any runtime.
	package func openApple26(
		nonce: InlineArray<12, UInt8>,
		authenticating aad: Span<UInt8>,
		_ bytes: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) {
		try openScratchApple26(key: key, nonce: nonce, authenticating: aad, &bytes, tag: tag)
	}

	package var description: String { "ChaCha20Poly1305([redacted])" }
	package var debugDescription: String { description }
}
