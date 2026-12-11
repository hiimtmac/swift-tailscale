// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Dataplane
import PacketFilter
import Testing

@Suite("Dataplane pinned Rust differential inspection")
struct DataplaneReferenceTests {
	@Test("Malformed lengths, extensions, fragments, transport headers and unaligned input")
	func replay() {
		var exceptions = 0
		for row in DataplaneInspectionFixtures.text.split(separator: "\n") {
			let fields = row.split(separator: " ")
			let bytes = fields[0] == "-" ? [] : DataplaneReferenceTests.decodeHex(fields[0])
			let approvedException = approvedFragmentCases.contains(String(fields[0]))
			if approvedException { exceptions += 1 }
			for offset in [0, 1, 7] {
				let storage = [UInt8](repeating: 0xee, count: offset) + bytes
				let result = PacketInspection.inspect(storage.span.extracting(offset...))
				if fields[1] == "-" {
					#expect(result == nil, "Rust rejects: \(fields[0])")
				} else {
					guard let result else {
						Issue.record("Swift rejected Rust-accepted packet: \(fields[0])")
						continue
					}
					#expect(result.length == Int(fields[1]))
					let source = DataplaneReferenceTests.decodeHex(fields[2])
					let destination = DataplaneReferenceTests.decodeHex(fields[3])
					#expect(result.info.src.byteCount == source.count)
					for i in source.indices {
						#expect(result.info.src[i] == source[i])
						#expect(result.info.dst[i] == destination[i])
					}
					#expect(result.info.ipProto.rawValue == Int64(fields[4]))
					if approvedException {
						#expect(UInt16(fields[5]) == 80)
						#expect(result.info.port == 0)
					} else {
						#expect(result.info.port == UInt16(fields[5]), "Packet: \(fields[0])")
					}
				}
			}
		}
		#expect(exceptions == 2)
	}
}

// Only these two unchanged Rust vectors differ under the RFC fragment policy (DP1).
private let approvedFragmentCases: Set<String> = [
	"6000000000582c00fd000000000000000000000000000001fd00000000000000000000000000000211000020005800000000005000500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	"6000000000582c00fd000000000000000000000000000001fd00000000000000000000000000000211000040005800000000005000500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
]

extension DataplaneReferenceTests {
	fileprivate static func decodeHex(_ text: Substring) -> [UInt8] {
		let chars = Array(text.utf8)

		func digit(_ byte: UInt8) -> UInt8 {
			byte <= 57 ? byte - 48 : byte - 87
		}

		return stride(from: 0, to: chars.count, by: 2).map {
			digit(chars[$0]) << 4 | digit(chars[$0 + 1])
		}
	}
}
