// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import PlatformFoundation
import Testing

@Suite("Go v1.104.1 Control compatibility")
struct UpstreamControlTests {
	@Test(
		"Current Go default omissions preserve decoded values",
		arguments: CurrentControlGoFixtures.cases.indices
	)
	func currentGo(_ index: Int) throws {
		let (kind, input, current) = CurrentControlGoFixtures.cases[index]
		let (oldKind, oldInput, historical) = ControlGoFixtures.cases[index]
		#expect(kind == oldKind && input == oldInput)
		#expect((current == nil) == (historical == nil))
		guard let current, let historical else { return }

		// Compare every encoded field, including defaults omitted by current Go.
		// Original-input acceptance and nil/empty policy remain in ControlWireTests:
		// Go re-encoding historically normalizes those distinctions and absent keys.
		// Independent integer-boundary tests retain exact-width numeric assertions.
		func compare<T: ControlValue>(_ type: T.Type) throws {
			func canonical(_ json: String) throws -> ControlTestJSON {
				let value = try type.decodeFixture(json)
				let bytes = try ControlJSON.encode(value)
				return try JSONDecoder().decode(ControlTestJSON.self, from: Data(bytes))
			}

			let old = try canonical(historical)
			#expect(try canonical(current) == old)
		}

		switch kind {
		case "map": try compare(MapResponse.self)
		case "node": try compare(Node.self)
		case "request": try compare(MapRequest.self)
		case "register": try compare(RegisterRequest.self)
		case "response": try compare(RegisterResponse.self)
		case "filter": try compare(FilterRule.self)
		case "host": try compare(HostInfo.self)
		default: Issue.record("Unknown Go fixture kind: \(kind)")
		}
	}
}
