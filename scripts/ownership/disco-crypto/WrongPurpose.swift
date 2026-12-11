// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: cannot convert value
import Disco
import Keys

func invalid(
	_ packet: Span<UInt8>,
	key: borrowing NodePrivateKey
) throws(CryptoError) -> [UInt8] {
	try CryptoBox.open(packet, using: key)
}
