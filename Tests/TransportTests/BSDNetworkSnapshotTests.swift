// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
@testable import TransportNative

@testable import Transport

@Suite("Darwin snapshot replacement")
struct BSDNetworkSnapshotTests {
	@Test(
		"Captured routes and interfaces produce owned state, and empty replacement removes candidates"
	)
	func replacement() throws {
		let routes = BSDDumpFixtures.samples.first { $0.name == "rt2" }!.bytes
		let interfaces = BSDDumpFixtures.samples.first { $0.name == "if2" }!.bytes
		var state = try BSDNetworkSnapshot.decode(routes: routes.span, interfaces: interfaces.span)
		#expect(!state.interfaces.isEmpty)
		#expect(!state.endpointCandidates.isEmpty)
		#expect(
			state.interfaces.values.allSatisfy { !$0.name.hasPrefix("utun") && !$0.name.hasPrefix("lo") }
		)
		let saved = state
		let empty: [UInt8] = []
		state = try BSDNetworkSnapshot.decode(routes: empty.span, interfaces: empty.span)
		#expect(state.interfaces.isEmpty && state.routes.isEmpty && state.endpointCandidates.isEmpty)
		#expect(!saved.endpointCandidates.isEmpty)
	}
}
