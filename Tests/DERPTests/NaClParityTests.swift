// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@testable import DERP

@Suite("NaCl current pinned Rust/Go parity")
struct NaClParityTests {
	@Test("exact boxes at block boundaries and all low-order encodings")
	func vectors() throws {
		let sender = try NodePrivateKey(bytes: InlineArray(repeating: 1))
		let receiver = try NodePrivateKey(bytes: InlineArray(repeating: 2))
		var count = 0
		for line in naclParityVectors.split(separator: "\n") {
			let fields = line.split(separator: "|")
			let peerBytes = decode(fields[1])
			let peer = DerpServerPublicKey(bytes: InlineArray { peerBytes[$0] })
			let nonceBytes = decode(fields[2])
			let nonce = NaClBox.Nonce { nonceBytes[$0] }
			let message = decode(fields[3])
			let expected = decode(fields[4])
			#expect(try NaClBox.seal(message.span, nonce: nonce, peer: peer, key: sender) == expected)
			let openingPeer =
				fields[0].hasPrefix("low")
				? peer : DerpServerPublicKey(bytes: sender.publicKey.copyBytes())
			for offset in 0..<8 {
				let padded = [UInt8](repeating: 42, count: offset) + expected
				#expect(
					try NaClBox.open(
						padded.span.extracting(offset...),
						nonce: nonce,
						peer: openingPeer,
						key: receiver
					)
						== message
				)
			}
			#expect(decode(fields[6]) == message)
			if message.count >= 2 { #expect(fields[5] == fields[6]) }
			count += 1
		}
		#expect(count == 36)
	}

	private func decode(_ text: Substring) -> [UInt8] {
		if text == "-" { return [] }
		let bytes = Array(text.utf8)
		return stride(from: 0, to: bytes.count, by: 2).map {
			UInt8(String(decoding: bytes[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
		}
	}
}
