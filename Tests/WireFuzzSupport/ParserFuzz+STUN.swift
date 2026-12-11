// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Transport
import TransportNative

extension ParserFuzz {
	static func stun(_ bytes: Span<UInt8>) {
		guard let response = try? STUN.decode(bytes) else { return }
		precondition(bytes.count >= 20 && bytes[0] == 1 && bytes[1] == 1)
		precondition(dword(bytes, 4) == 0x2112_a442)
		let end = 20 + Int(word(bytes, 2))
		precondition(end <= bytes.count)
		for i in 0..<12 { precondition(response.transaction.bytes[i] == bytes[8 + i]) }
		// Independently walk attributes with byte arithmetic. Every accepted
		// address must come from the final recognized XOR attribute, or from the
		// final ordinary mapped attribute when no XOR attribute was present.
		var offset = 20
		var selected = 0
		var fallback = 0
		while offset < end {
			precondition(end - offset >= 4)
			let kind = word(bytes, offset)
			let length = Int(word(bytes, offset + 2))
			let padded = ((length + 3) / 4) * 4
			precondition(padded <= end - offset - 4)
			if kind == 1 { fallback = offset + 4 }
			if kind == 0x20 || kind == 0x8020 { selected = offset + 4 }
			offset += 4 + padded
		}
		let xor = selected != 0
		if !xor { selected = fallback }
		precondition(selected != 0)
		let length = bytes[selected + 1] == 1 ? 4 : 16
		var number: UInt128 = 0
		for i in 0..<length {
			number = number * 256 + UInt128(bytes[selected + 4 + i] ^ (xor ? bytes[4 + i] : 0))
		}
		let is4 = length == 4 || number >> 32 == 0xffff
		precondition(response.address.ip.isIPv4 == is4)
		precondition(response.address.ip.number == (is4 ? number & 0xffff_ffff : number))
		precondition(response.address.port == word(bytes, selected + 2) ^ (xor ? 0x2112 : 0))
		// Request construction has fixed shape for every possible transaction ID.
		let request = STUN.request(transaction: response.transaction)
		precondition(request[0] == 0 && request[1] == 1 && request[3] == 20)
		for i in 0..<12 { precondition(request[8 + i] == bytes[8 + i]) }
	}
}
