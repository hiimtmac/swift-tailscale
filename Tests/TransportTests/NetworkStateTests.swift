// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// different_gateway ported from ts_netmon/src/netmon.rs at b44db0da2dc2.
import BART
import Testing
@testable import TransportNative

@testable import Transport

@Suite("ts_netmon::netmon::test")
struct NetworkStateTests {
	let first = InterfaceID(source: .replay, index: 0)
	let second = InterfaceID(source: .replay, index: 1)
	let address = InterfaceAddress(.v4([10, 0, 0, 2]), prefixLength: 24)

	func route(
		_ gateway: IPAddress,
		metric: UInt64 = 0
	) -> NetworkRoute {
		NetworkRoute(
			destination: InterfaceAddress(.v4([0, 0, 0, 0]), prefixLength: 0),
			gateways: [gateway],
			metric: metric
		)
	}

	@Test("different_gateway")
	func differentGateway() {
		var state = NetworkState()
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "test", up: true)))
		#expect(state.defaultIPv4 == nil)
		let one = route(.v4([1, 2, 3, 4]))
		let two = route(.v4([5, 6, 7, 8]))
		#expect(one.isDefault && two.isDefault)
		state.apply(.routeUpsert(first, one))
		#expect(state.defaultIPv4 == first)
		state.apply(.routeUpsert(first, two))
		#expect(state.defaultIPv4 == first)
		state.apply(.routeRemoved(first, one))
		#expect(state.defaultIPv4 == first)
		state.apply(.routeRemoved(first, two))
		#expect(state.defaultIPv4 == nil)
	}

	@Test("Approved correction: increasing a route metric removes the old preference")
	func metricReplacement() {
		var state = NetworkState()
		for id in [first, second] {
			state.apply(.interfaceUpsert(NetworkInterface(id: id, name: "test", up: true)))
		}
		state.apply(.routeUpsert(first, route(.v4([1, 2, 3, 4]), metric: 1)))
		state.apply(.routeUpsert(second, route(.v4([5, 6, 7, 8]), metric: 10)))
		#expect(state.defaultIPv4 == first)
		state.apply(.routeUpsert(first, route(.v4([1, 2, 3, 4]), metric: 20)))
		#expect(state.defaultIPv4 == second)
	}

	@Test("Approved correction: strong deletion cannot resurrect addresses or routes")
	func reusedInterfaceID() {
		var state = NetworkState()
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "old", up: true)))
		state.apply(.addressUpsert(first, address))
		state.apply(.routeUpsert(first, route(.v4([1, 2, 3, 4]))))
		#expect(state.endpointCandidates.count == 1)
		state.apply(.interfaceRemoved(first))
		#expect(state.addresses.isEmpty && state.routes.isEmpty)
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "new", up: true)))
		#expect(state.endpointCandidates.isEmpty)
		#expect(state.defaultIPv4 == nil)
	}

	@Test("Deterministic address, route and link replay replaces endpoint candidates")
	func replay() {
		var state = NetworkState()
		state.apply(.addressUpsert(first, address))
		#expect(state.endpointCandidates.isEmpty)
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "test", up: true)))
		let saved = state
		#expect(
			state.endpointCandidates == [EndpointCandidate(interface: first, address: address.address)]
		)
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "test", up: false)))
		#expect(state.endpointCandidates.isEmpty)
		state.apply(.addressRemoved(first, address))
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "test", up: true)))
		#expect(state.endpointCandidates.isEmpty)
		#expect(saved.endpointCandidates.count == 1)
	}

	@Test("Weak deletion waits for per-resource removal")
	func weakDeletion() {
		var state = NetworkState(strongDeleteConsistency: false)
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "test", up: true)))
		state.apply(.addressUpsert(first, address))
		let gateway = route(.v4([1, 2, 3, 4]))
		state.apply(.routeUpsert(first, gateway))
		state.apply(.interfaceRemoved(first))
		#expect(state.endpointCandidates.isEmpty)
		#expect(state.defaultIPv4 == first)
		#expect(state.addresses[first]?.contains(address) == true)
		state.apply(.addressRemoved(first, address))
		#expect(state.addresses.isEmpty)
		state.apply(.routeRemoved(first, gateway))
		#expect(state.defaultIPv4 == nil)
	}

	@Test("Family, interface metric, down state, ties and on-link routes")
	func routeSelection() {
		var state = NetworkState()
		state.apply(
			.interfaceUpsert(NetworkInterface(id: first, name: "one", up: true, metricIPv4: 100))
		)
		state.apply(.interfaceUpsert(NetworkInterface(id: second, name: "two", up: true)))
		state.apply(.routeUpsert(first, route(.v4([1, 2, 3, 4]))))
		state.apply(.routeUpsert(second, route(.v4([5, 6, 7, 8]), metric: 100)))
		#expect(state.defaultIPv4 == first)
		let v6 = NetworkRoute(
			destination: InterfaceAddress(.v6(.init(repeating: 0)), prefixLength: 0),
			gateways: [.v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]
		)
		state.apply(.routeUpsert(second, v6))
		#expect(state.defaultIPv6 == second)
		state.apply(.interfaceUpsert(NetworkInterface(id: first, name: "one", up: false)))
		#expect(state.defaultIPv4 == second)
		state.apply(.routeRemoved(second, route(.v4([5, 6, 7, 8]))))
		#expect(state.defaultIPv4 == nil)
		state.apply(
			.routeUpsert(
				second,
				NetworkRoute(destination: InterfaceAddress(.v4([0, 0, 0, 0]), prefixLength: 0))
			)
		)
		#expect(state.defaultIPv4 == nil)
	}

	@Test("Candidate filtering matches direct runtime address exclusions")
	func candidateFiltering() {
		let invalid: [IPAddress] = [
			.v4([0, 0, 0, 0]), .v4([127, 0, 0, 1]), .v4([255, 255, 255, 255]),
			.v4([224, 0, 0, 1]), .v4([192, 0, 2, 1]), .v4([198, 51, 100, 1]),
			.v4([203, 0, 113, 1]), .v4([100, 64, 0, 1]),
			.v6(.init(repeating: 0)), .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
			.v6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
			.v6([0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
		]
		for value in invalid { #expect(!EndpointCandidate.accepts(value)) }
		#expect(EndpointCandidate.accepts(.v4([10, 0, 0, 2])))
		#expect(EndpointCandidate.accepts(.v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])))
	}
}
