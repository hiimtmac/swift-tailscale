// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Testing

@Suite("Control field lookup preserves Go matching")
struct ControlFieldLookupTests {
	@Test("Every field of the main map schemas keeps ASCII and Unicode simple folds")
	func schemas() throws {
		try check(Node.Field.self)
		try check(MapResponse.Field.self)
		try check(HostInfo.Field.self)
		try check(DerpServer.Field.self)
		try check(DNSConfig.Field.self)
		try check(PeerChange.Field.self)
		try check(RegisterRequest.Field.self)
		try check(RegisterResponse.Field.self)
	}

	private func check<F: ControlRecordField & Equatable>(_ type: F.Type) throws {
		for field in F.knownFields {
			let name = field.rawValue
			let folded = String(name.map { c in c == "s" ? "ſ" : c == "k" ? "K" : c })
			for text in [name, name.uppercased(), folded] {
				#expect(try F.field(for: text.utf8Span) == field)
			}
			for text in [name + "_", "_" + name, "ß" + name, name + "\0"] {
				#expect(try F.field(for: text.utf8Span) == .unknown)
			}
		}
	}
}
