// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Disco
import Keys

@_lifetime(copy packet)
func invalid(
	_ packet: Span<UInt8>,
	key: borrowing DiscoPrivateKey
) throws -> Plaintext {
	let opened = try CryptoBox.open(packet, using: key)
	return try Plaintext(opened.span)
}
