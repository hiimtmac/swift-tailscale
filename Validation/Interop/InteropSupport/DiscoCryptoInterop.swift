// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Development-only crypto oracle. Arguments contain public test keys, never user keys.
import Compatibility
import Disco
import Keys

enum DiscoCryptoInterop {
	static func run(
		seal: Bool,
		secretText: String,
		peerOrPacket: String,
		message: String?,
		nonce: String?
	) throws {
		let secret = unhex(secretText)
		let key = try DiscoKeyPair(bytes: InlineArray { secret[$0] })
		do {
			if seal {
				let peerBytes = unhex(peerOrPacket)
				let peer = DiscoPublicKey(bytes: InlineArray { peerBytes[$0] })
				let message = unhex(message!)
				let packet: UniqueArray<UInt8>
				if let nonceText = nonce {
					let nonce = unhex(nonceText)
					packet = try CryptoBox.seal(
						message.span,
						to: peer,
						using: key,
						nonce: InlineArray { nonce[$0] }
					)
				} else {
					packet = try CryptoBox.seal(message.span, to: peer, using: key)
				}
				print(hex(packet.span))
			} else {
				let packet = unhex(peerOrPacket)
				let plaintext = try CryptoBox.open(packet.span, using: key.privateKey)
				print(hex(plaintext.span))
			}
		} catch {
			print("error:\(error)")
		}
	}

	static func unhex(_ text: String) -> [UInt8] {
		if text == "-" { return [] }
		let digits = Array(text.utf8)
		precondition(digits.count.isMultiple(of: 2))
		return stride(from: 0, to: digits.count, by: 2).map {
			UInt8(String(decoding: digits[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
		}
	}

	static func hex(_ bytes: Span<UInt8>) -> String {
		if bytes.isEmpty { return "-" }
		let digits = Array("0123456789abcdef".utf8)
		var text: [UInt8] = []
		for index in bytes.indices {
			let byte = bytes[index]
			text.append(digits[Int(byte >> 4)])
			text.append(digits[Int(byte & 15)])
		}
		return String(decoding: text, as: UTF8.self)
	}
}
