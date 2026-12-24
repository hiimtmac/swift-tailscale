// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import TransportNative

@testable import Tailscale

@Suite("Node port mapping")
struct NodePortMappingTests {
	@Test("A cancelled mapper is a cancelled service, not a failure")
	func errors() {
		#expect(NodeError.service(PortMapperError.cancelled, in: .direct) == .cancelled)
		#expect(NodeError.service(PortMapperError.alreadyStarted, in: .direct) == .alreadyStarted)
		#expect(NodeError.service(PortMapperError.clockFailed, in: .direct) == .serviceFailed(.direct, "clockFailed"))
	}

	@Test("Mapping is on by default except on Apple's device platforms, and an application can change it")
	func setting() {
		var configuration = Tailscale::NodeConfiguration(environment: ["TS_DISABLE_PORTMAPPER": "1"])
		#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
			#expect(!configuration.mapsPorts)
		#else
			// The variable is applied when the node starts, not stored as the application's choice.
			#expect(configuration.mapsPorts)
		#endif
		let initial = configuration
		configuration.mapsPorts.toggle()
		#expect(configuration.mapsPorts != initial.mapsPorts)
		#expect(configuration != initial)
	}

	@Test(
		"TS_DISABLE_PORTMAPPER turns the mapper off as in Go",
		arguments: [(nil, false), ("", false), ("0", false), ("false", false), ("1", true), ("true", true)]
			as [(String?, Bool)]
	)
	func environment(
		value: String?,
		disables: Bool
	) {
		var environment: [String: String] = [:]
		environment["TS_DISABLE_PORTMAPPER"] = value
		#expect(NodeDirectTransport<ContinuousClock>.disablesPortMapper(environment: environment) == disables)
	}
}
