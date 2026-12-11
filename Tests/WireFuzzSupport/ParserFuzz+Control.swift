// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore

extension ParserFuzz {
	/// Exercise typed control fields in addition to arbitrary JSON syntax.
	package static func control(_ input: Span<UInt8>) {
		// Exercise framing over arbitrary bytes, including advertised lengths and EOF.
		var framed = ByteBuffer(bytes: input.indices.map { input[$0] })
		var decoder = MapFrameDecoder()
		while (try? decoder.next(from: &framed)) != nil {}
		_ = try? decoder.finish()
		if let raw = try? ControlJSON.decode(RawJSON.self, from: input) {
			let bytes = try! ControlJSON.encode(raw)
			let decoded = try! ControlJSON.decode(RawJSON.self, from: bytes.span)
			precondition(raw == decoded)
		}
		if let map = try? ControlJSON.decode(MapResponse.self, from: input) {
			let bytes = try! ControlJSON.encode(map)
			let decoded = try! ControlJSON.decode(MapResponse.self, from: bytes.span)
			precondition(decoded.seq == map.seq)
			precondition(decoded.node?.id == map.node?.id)
			precondition(decoded.node?.capMap == map.node?.capMap)
			precondition(decoded.peersRemoved == map.peersRemoved)
			precondition(decoded.packetFilter == map.packetFilter)
		}
		if let rule = try? ControlJSON.decode(FilterRule.self, from: input) {
			let bytes = try! ControlJSON.encode(rule)
			precondition(try! ControlJSON.decode(FilterRule.self, from: bytes.span) == rule)
			// Range decomposition must not overflow, including full-family ranges.
			_ = rule.networkRule
		}
	}
}
