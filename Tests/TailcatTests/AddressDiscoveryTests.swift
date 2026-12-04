// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailcat
import Testing

struct AddressDiscoveryTests {
	@Test func firstTailcatRecord() async throws {
		let address = Identity(relay: .region(id: 1)).address
		let found = try await Client.discoverAddress(for: "peer.example") { host in
			#expect(host == "peer.example")
			return ["other=value", "tailcat= \(address) \t", "tailcat=invalid"]
		}
		#expect(found == address)
	}

	@Test func missingOrInvalidRecord() async {
		await #expect(throws: TailcatError.discoveryRecordMissing) {
			try await Client.discoverAddress(for: "peer.example") { _ in ["other=value"] }
		}
		await #expect(throws: TailcatError.invalidAddress) {
			try await Client.discoverAddress(for: "peer.example") { _ in ["tailcat=invalid"] }
		}
	}

	@Test func resolverFailure() async {
		await #expect(throws: CancellationError.self) {
			try await Client.discoverAddress(for: "peer.example") { _ in throw CancellationError() }
		}
	}
}
