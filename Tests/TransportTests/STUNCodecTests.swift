// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_netcheck::stun has no tests at b44db0da; pinned Go vectors and differential cases.
import Control
import Testing
@testable import TransportNative

@testable import Transport

@Suite("STUN codec and pinned Go/Rust differential behavior")
struct STUNCodecTests {
	@Test("tailscale.com/net/stun.TestParseResponse and adversarial differential cases")
	func responses() throws {
		for row in stunReferenceCases.split(separator: "\n") {
			let fields = row.split(separator: "|", omittingEmptySubsequences: false)
			let bytes = decode(String(fields[1]))
			if fields[2] == "error" {
				#expect(throws: STUNError.self, "\(fields[0])") { try STUN.decode(bytes.span) }
			} else {
				let expected = fields[2].split(separator: ",")
				let result = try STUN.decode(bytes.span)
				#expect(
					(0..<12).map { result.transaction.bytes[$0] } == decode(String(expected[0])),
					"\(fields[0])"
				)
				#expect(try result.address == SocketAddressText(String(expected[1])), "\(fields[0])")
			}
		}
	}

	@Test("ts_netcheck::stun::new_txn / Go TestAttrOrderForXdpDERP")
	func request() throws {
		let tx = STUNTransactionID(bytes: InlineArray { UInt8($0) })
		let request = STUN.request(transaction: tx)
		#expect(
			(0..<40).map { request[$0] }
				== decode(
					"000100142112a442000102030405060708090a0b802200087461696c6e6f6465802800048aabad90"
				)
		)
		#expect(STUNTransactionID() != STUNTransactionID())
		#expect(throws: STUNError.notSuccessResponse) { try STUN.decode(request.span) }
	}

	private func decode(_ text: String) -> [UInt8] {
		let bytes = Array(text.utf8)
		return stride(from: 0, to: bytes.count, by: 2).map {
			UInt8(String(decoding: bytes[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
		}
	}
}
