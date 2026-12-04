// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane

extension ParserFuzz {
	static func dataplane(_ bytes: Span<UInt8>) {
		let identified = PacketIdent.identify(bytes)
		precondition(identified.payloadOffset <= bytes.count)
		if identified.geneve != nil { precondition(identified.payloadOffset == 8) }
		if identified.type == .stunBinding {
			precondition(bytes.count >= 20 && bytes[0] < 64 && bytes[1] == 1)
			precondition(bytes[4] == 0x21 && bytes[5] == 0x12 && bytes[6] == 0xa4 && bytes[7] == 0x42)
		}
		if let inspected = PacketInspection.inspect(bytes) {
			let length = inspected.length
			precondition(length <= bytes.count)
			if bytes[0] >> 4 == 4 {
				precondition(length >= 20 && length == Int(word(bytes, 2)))
			} else {
				precondition(bytes[0] >> 4 == 6 && length >= 40)
				precondition(length == 40 + Int(word(bytes, 4)))
			}
			// Trimming trailing padding must not change metadata or acceptance.
			precondition(PacketInspection.inspect(bytes.extracting(..<length)) == inspected)
		}
	}
}
