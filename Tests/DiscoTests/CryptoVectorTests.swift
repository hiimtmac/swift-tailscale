// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Disco
import Keys
import Testing

@Suite("Disco authenticated Rust/Go differential vectors")
struct DiscoCryptoVectorTests {
	@Test("complete wrappers match both references at eight input alignments")
	func vectors() throws {
		var count = 0
		for line in discoCryptoVectors.split(separator: "\n") {
			let fields = line.split(separator: "|")
			let senderByte = UInt8(fields[1])!
			let sender = try DiscoKeyPair(bytes: .init(repeating: senderByte))
			let receiver = try DiscoKeyPair(bytes: .init(repeating: 3 - senderByte))
			let message = cryptoHex(fields[2])
			let packet = cryptoHex(fields[3])
			#expect(cryptoHex(fields[5]) == message)
			let header = try Header(packet.span)
			if message.count >= 2 {
				let sealed = try CryptoBox.seal(
					message.span,
					to: receiver.publicKey,
					using: sender,
					nonce: header.nonce
				)
				#expect(discoArray(sealed.span) == packet)
				for offset in 0..<8 {
					let padded = [UInt8](repeating: 0, count: offset) + packet
					let opened = try CryptoBox.open(
						padded.span.extracting(offset...),
						using: receiver.privateKey
					)
					#expect(opened == message)
				}
			} else {
				#expect(throws: CryptoError.wire(.tooShort)) {
					try CryptoBox.open(packet.span, using: receiver.privateKey)
				}
				#expect(throws: CryptoError.wire(.tooShort)) {
					_ = try CryptoBox.seal(message.span, to: receiver.publicKey, using: sender)
				}
			}
			count += 1
		}
		#expect(count == 17)
	}

	@Test("NaCl backend matches the reproduced low-order acceptance in Rust and Go")
	func lowOrder() throws {
		let receiver = try DiscoKeyPair(bytes: .init(repeating: 2))
		let packet = cryptoHex(discoLowOrderPacket[...])
		// Preserve the original forged packet. The former libsodium backend rejected it;
		// 12.1 selects the reference acceptance (C2, `Sources/Disco/Disco.docc/DiscoCrypto.md`).
		let expected = [UInt8(1), 0] + [UInt8](repeating: 7, count: 44)
		#expect(try CryptoBox.open(packet.span, using: receiver.privateKey) == expected)
		let message: [UInt8] = [3, 0]
		for point in discoLowOrderPoints.split(separator: "\n") {
			for highBit in [false, true] {
				var raw = cryptoHex(point)
				if highBit { raw[31] |= 0x80 }
				let peer = DiscoPublicKey(bytes: InlineArray { raw[$0] })
				let sealed = try CryptoBox.seal(message.span, to: peer, using: receiver)
				#expect(sealed.count == Packet.minimumByteCount + message.count)
				var altered = packet
				altered.replaceSubrange(6..<38, with: raw)
				#expect(try CryptoBox.open(altered.span, using: receiver.privateKey) == expected)
				// The cached agreement (DX3) keeps C2 acceptance in both directions.
				let shared = try SharedKey(peer: peer, using: receiver)
				#expect(try CryptoBox.seal(message.span, with: shared).count == sealed.count)
				#expect(try CryptoBox.open(altered.span, with: shared) == expected)
			}
		}
	}
}

func cryptoHex(_ text: Substring) -> [UInt8] {
	if text == "-" { return [] }
	let bytes = Array(text.utf8)
	return stride(from: 0, to: bytes.count, by: 2).map {
		UInt8(String(decoding: bytes[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
	}
}
