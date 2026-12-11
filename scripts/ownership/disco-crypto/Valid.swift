// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Disco
import Keys

func valid(
	_ packet: Span<UInt8>,
	key: borrowing DiscoPrivateKey
) throws(CryptoError) -> [UInt8] {
	try CryptoBox.open(packet, using: key)
}

func validShared(
	_ packet: Span<UInt8>,
	peer: DiscoPublicKey,
	key: borrowing DiscoKeyPair
) throws -> [UInt8] {
	let shared = try SharedKey(peer: peer, using: key)
	return try CryptoBox.open(packet, with: shared)
}
