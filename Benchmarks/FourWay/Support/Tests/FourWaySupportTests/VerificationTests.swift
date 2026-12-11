// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if canImport(FoundationEssentials)
	import FoundationEssentials
#else
	import Foundation
#endif
import Testing

@testable import FourWaySupport

@Suite("Four-way payload verification")
struct VerificationTests {
	private let configuration = DriverConfiguration(
		control: "unused",
		auth: "unused",
		directory: "unused",
		role: "receive",
		peer: "unused",
		bytes: 16384,
		chunk: 16384,
		connections: 1,
		warmup: 0
	)

	@Test("Valid arrays, slices and binding data preserve every byte", arguments: [0, 1, 63, 16384])
	func valid(_ count: Int) throws {
		let bytes = [UInt8](repeating: 90, count: count)
		try configuration.verify(bytes)
		try configuration.verify(bytes[...])
		try configuration.verify(Data(bytes).span)
	}

	@Test("Corruption at each boundary is rejected", arguments: [0, 1, 63, 8192, 16383])
	func corruption(_ offset: Int) {
		var bytes = [UInt8](repeating: 90, count: 16384)
		bytes[offset] = 91
		#expect(throws: DriverError.self) { try configuration.verify(bytes) }
		#expect(throws: DriverError.self) { try configuration.verify(bytes[...]) }
		#expect(throws: DriverError.self) { try configuration.verify(Data(bytes).span) }
	}
}
