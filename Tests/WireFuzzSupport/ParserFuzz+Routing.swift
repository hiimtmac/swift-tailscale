// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Dataplane
import Tunnel

extension ParserFuzz {
	static func routingDestination(_ bytes: Span<UInt8>) {
		let actual = Packet.destination(bytes)
		let version = bytes.isEmpty ? 0 : bytes[0] >> 4
		let offset: Int
		let width: Int
		if version == 4, bytes.count >= 20 {
			offset = 16
			width = 4
		} else if version == 6, bytes.count >= 40 {
			offset = 24
			width = 16
		} else {
			precondition(actual == nil)
			return
		}
		guard let actual else { preconditionFailure("lost routing destination") }
		precondition(actual.byteCount == width)
		for i in 0..<width { precondition(actual[i] == bytes[offset + i]) }
	}
}
