// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import Testing

@testable import Keys

/// The Apple 26 runtime key-import path must import the same key as the native
/// path that Linux and Apple 27+ runtimes select.
@Suite("Keys Apple 26 key bytes")
struct ContiguousKeyBytesTests {
	@Test("copied_key_bytes_import_the_same_private_key")
	func sameKey() throws {
		let seed = InlineArray<32, UInt8> { UInt8(200 - $0) }
		let native = try Curve25519.Signing.PrivateKey(rawBytes: seed)
		let copied = try Curve25519.Signing.PrivateKey(copyingRawBytes: seed)
		#expect(native.publicKey.rawRepresentation == copied.publicKey.rawRepresentation)
	}
}
