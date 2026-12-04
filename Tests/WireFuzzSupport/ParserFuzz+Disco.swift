// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Disco
import Keys

extension ParserFuzz {
	/// Independent byte arithmetic checks accepted fields and canonical output.
	package static func disco(_ bytes: Span<UInt8>) {
		let magic =
			bytes.count >= 62 && bytes[0] == 0x54 && bytes[1] == 0x53
			&& bytes[2] == 0xf0 && bytes[3] == 0x9f && bytes[4] == 0x92 && bytes[5] == 0xac
		precondition(Header.isDiscoMessage(bytes) == magic)
		if magic { discoCrypto(bytes) }
		do {
			let header = try Header(bytes)
			precondition(magic)
			equal(header.senderPublicKey.bytes, bytes.extracting(6..<38))
			equal(header.nonce.span, bytes.extracting(38..<62))
		} catch {
			precondition(bytes.count < 62 ? error == .tooShort : error == .wrongMagic)
		}
		do {
			let packet = try Packet(bytes)
			precondition(magic && bytes.count >= 78)
			equal(packet.tag, bytes.extracting(62..<78))
			equal(packet.ciphertext, bytes.extracting(78...))
			try withTemporaryAllocation(of: UInt8.self, capacity: bytes.count) {
				output throws(WireError) in
				let packet = try Packet(bytes)
				try Packet.write(header: packet.header, sealedBody: bytes.extracting(62...), to: &output)
				equal(output.span, bytes)
			}
		} catch {
			precondition(bytes.count < 78 ? error == .tooShort : error == .wrongMagic)
		}
		do {
			let message = try Plaintext(bytes)
			precondition(bytes.count >= 2 && message.rawType == bytes[0] && message.version == bytes[1])
			switch message.type {
			case .ping:
				let ping = try message.ping()
				precondition(bytes.count >= 14)
				equal(ping.transactionID.span, bytes.extracting(2..<14))
				let paddingStart: Int
				var hasNodeKey = false
				if bytes.count >= 46 {
					for index in 14..<46 { hasNodeKey = hasNodeKey || bytes[index] != 0 }
				}
				if hasNodeKey {
					equal(ping.nodeKey.bytes, bytes.extracting(14..<46))
					paddingStart = 46
				} else {
					let key = ping.nodeKey
					for i in 0..<32 { precondition(key.bytes[i] == 0) }
					paddingStart = 14
				}
				equal(ping.padding, bytes.extracting(paddingStart...))
				try withTemporaryAllocation(of: UInt8.self, capacity: ping.encodedSize) {
					output throws(WireError) in
					let ping = try Plaintext(bytes).ping()
					try ping.write(to: &output)
					precondition(output.span[0] == 1 && output.span[1] == 0)
					equal(output.span.extracting(2..<14), bytes.extracting(2..<14))
					equal(output.span.extracting(14..<46), ping.nodeKey.bytes)
					equal(output.span.extracting(46...), ping.padding)
				}
			case .pong:
				let pong = try message.pong()
				precondition(bytes.count >= 32)
				equal(pong.transactionID.span, bytes.extracting(2..<14))
				equal(pong.source.addressV6.span, bytes.extracting(14..<30))
				precondition(pong.source.port == word(bytes, 30))
				try withTemporaryAllocation(of: UInt8.self, capacity: 32) { output throws(WireError) in
					let pong = try Plaintext(bytes).pong()
					try pong.write(to: &output)
					precondition(output.span[0] == 2 && output.span[1] == 0)
					equal(output.span.extracting(2...), bytes.extracting(2..<32))
				}
			case .callMeMaybe:
				let cmm = try message.callMeMaybe()
				let count = bytes[1] == 0 && (bytes.count - 2) % 18 == 0 ? (bytes.count - 2) / 18 : 0
				precondition(cmm.count == count)
				// Do not allocate an endpoint array: the view should remain useful for
				// maximum-size hostile datagrams without allocation proportional to count.
				for i in 0..<count {
					let endpoint = cmm[i]
					let start = 2 + i * 18
					equal(endpoint.addressV6.span, bytes.extracting(start..<(start + 16)))
					precondition(endpoint.port == word(bytes, start + 16))
					try withTemporaryAllocation(of: UInt8.self, capacity: 18) { output throws(WireError) in
						let endpoint = try Endpoint(bytes.extracting(start..<(start + 18)))
						try endpoint.write(to: &output)
						equal(output.span, bytes.extracting(start..<(start + 18)))
					}
				}
			default: precondition(bytes[0] != 1 && bytes[0] != 2 && bytes[0] != 3)
			}
		} catch {
			precondition(error == .tooShort)
			precondition(
				bytes.count < 2 || (bytes[0] == 1 && bytes.count < 14)
					|| (bytes[0] == 2 && bytes.count < 32)
			)
		}
	}
}
