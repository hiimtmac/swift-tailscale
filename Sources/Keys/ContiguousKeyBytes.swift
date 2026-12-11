// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation

/// Crypto keys imported from raw bytes. Foundation's `InlineArray: ContiguousBytes`
/// conformance is Apple 27 only (always available elsewhere), so fixed-size key
/// material goes through ``init(rawBytes:)`` instead of `init(rawRepresentation:)`.
protocol RawKeyImport {
	init<D: ContiguousBytes>(rawRepresentation data: D) throws
}

extension Curve25519.Signing.PrivateKey: RawKeyImport {}
extension Curve25519.KeyAgreement.PrivateKey: RawKeyImport {}
extension Curve25519.KeyAgreement.PublicKey: RawKeyImport {}

extension RawKeyImport {
	/// Linux and Apple 27+ runtimes pass the inline bytes unchanged. An Apple 26
	/// runtime imports from an array copy that is cleared before release.
	init<let count: Int>(rawBytes bytes: InlineArray<count, UInt8>) throws {
		if #available(anyAppleOS 27, *) {
			try self.init(rawRepresentation: bytes)
		} else {
			try self.init(copyingRawBytes: bytes)
		}
	}

	/// The Apple 26 runtime path of ``init(rawBytes:)``, reachable from tests.
	/// Out of line so it does not enlarge the native path it branches from.
	@inline(never)
	init<let count: Int>(copyingRawBytes bytes: InlineArray<count, UInt8>) throws {
		var copy = [UInt8](repeating: 0, count: count)
		for index in 0..<count { copy[index] = bytes[index] }
		defer { clearKeyBytes(copy.mutableSpan) }
		try self.init(rawRepresentation: copy)
	}
}

/// Kept out of line and unoptimized so the stores before release are retained.
@inline(never)
@_optimize(none)
private func clearKeyBytes(_ bytes: consuming MutableSpan<UInt8>) {
	for index in bytes.indices { bytes[index] = 0 }
}
