// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum DiscoCryptoInterop {
	static func main() throws(InteropFailure) {
		let arguments = DiscoArguments.parseOrExit()
		try InteropProbe.discoCrypto(
			seal: arguments.operation == .seal,
			secretText: arguments.secret,
			peerOrPacket: arguments.peerOrPacket,
			message: arguments.message,
			nonce: arguments.nonce
		)
	}
}
