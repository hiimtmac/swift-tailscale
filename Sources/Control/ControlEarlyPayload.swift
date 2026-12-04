// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum ControlEarlyPayloadError: Error, Equatable {
	case tooLong
}

/// The optional TS2021 early payload precedes the first HTTP/2 frame. Inspect
/// retained plaintext without consuming it, so fragmented input loses no bytes.
package enum ControlEarlyPayload {
	/// Validate the optional early challenge before releasing it to HTTP/2.
	package static func validateChallenge(_ bytes: Span<UInt8>) throws(RegistrationError) {
		try ControlEarlyNoise.validate(bytes)
	}

	/// nil means more bytes are needed; zero means all bytes belong to HTTP/2.
	/// A positive result frames the payload; the caller must validate its JSON
	/// before discarding that prefix. Call only until the first non-nil result.
	/// The enclosing transport handles EOF and cancellation.
	package static func bytesToSkip(in bytes: Span<UInt8>) throws(ControlEarlyPayloadError) -> Int? {
		guard bytes.count >= 9 else { return nil }
		// Go ts2021 EarlyPayloadMagic "\xff\xff\xffTS", then a 4-byte big-endian length.
		let magic: InlineArray<5, UInt8> = [255, 255, 255, 84, 83]
		for index in magic.indices where bytes[index] != magic[index] { return 0 }
		let length = bytes.bytes.load(fromByteOffset: 5, as: UInt32.self).bigEndian
		// Go control/ts2021 accepts up to 10 MiB; the Rust 1 KiB cap is narrower.
		guard length <= 10 * 1024 * 1024 else { throw .tooLong }
		let end = 9 + Int(length)
		return bytes.count >= end ? end : nil
	}
}
