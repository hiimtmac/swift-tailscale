// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.90.0 control/controlclient/map_test.go.
import PlatformFoundation
import Testing

@testable import Control

@Suite("control/controlclient::TestDeltaDERPMap")
struct MapDERPTests {
	@Test("nothing-to-nothing")
	func nothing() throws {
		try run([("null", "null"), ("null", "null")])
	}

	@Test("regions-sticky")
	func sticky() throws {
		let full = "{\"Regions\":\(MapPollingGoFixtures.regions1)}"
		try run([(full, full), ("{}", full)])
	}

	@Test("regions-change")
	func changed() throws {
		let first = "{\"Regions\":\(MapPollingGoFixtures.regions1)}"
		let second = "{\"Regions\":\(MapPollingGoFixtures.regions2)}"
		try run([(first, first), (second, second)])
	}

	@Test("home-params")
	func home() throws {
		let first = "{\"Regions\":\(MapPollingGoFixtures.regions1)}"
		let params = #""HomeParams":{"RegionScore":{"1":0.5}}"#
		try run([
			(first, first), ("{\(params)}", "{\"Regions\":\(MapPollingGoFixtures.regions1),\(params)}"),
		])
	}

	@Test("home-params-sub-fields")
	func subfields() throws {
		let first =
			"{\"Regions\":\(MapPollingGoFixtures.regions1),\"HomeParams\":{\"RegionScore\":{\"1\":0.5}}}"
		try run([
			(first, first),
			(#"{"HomeParams":{"RegionScore":null}}"#, first),
			(
				#"{"HomeParams":{"RegionScore":{}}}"#,
				"{\"Regions\":\(MapPollingGoFixtures.regions1),\"HomeParams\":{\"RegionScore\":{}}}"
			),
		])
	}

	@Test("Explicit empty regions clears them; omitted and null regions retain them")
	func presence() throws {
		let full = "{\"Regions\":\(MapPollingGoFixtures.regions1)}"
		try run([(full, full), (#"{"Regions":null}"#, full), (#"{"Regions":{}}"#, #"{"Regions":{}}"#)])
	}

	@Test("Null region definitions are deleted, as in Go")
	func nullRegions() throws {
		let text = #"{"Regions":{"1":{"RegionName":"kept"},"5":null}}"#
		let map = try ControlJSON.decode(DerpMap.self, from: Array(text.utf8).span)
		#expect(Array(map.regions.keys) == [1])
		#expect(map.regions[1]?.name == "kept")
		let full = "{\"Regions\":\(MapPollingGoFixtures.regions1)}"
		try run([(full, full), (#"{"Regions":{"5":null}}"#, #"{"Regions":{}}"#)])
	}

	@Test("Numeric region aliases retain Go source ordering")
	func numericRegionKeys() throws {
		let text = #"{"Regions":{"01":{"RegionName":"first"},"1":{"RegionName":"last"}}}"#
		let map = try ControlJSON.decode(DerpMap.self, from: Array(text.utf8).span)
		#expect(map.regions[1]?.name == "last")
	}

	private func run(_ steps: [(String, String)]) throws {
		var state = NetmapState()
		var initial = MapResponse()
		initial.node = Node()
		try state.apply(initial, now: .zero)
		for (input, expected) in steps {
			let bytes = Array("{\"DERPMap\":\(input)}".utf8)
			let response = try ControlJSON.decode(MapResponse.self, from: bytes.span)
			// Presence must survive encoding too: otherwise a relay changes after a round trip.
			let roundTrip = try ControlJSON.encode(response)
			try state.apply(ControlJSON.decode(MapResponse.self, from: roundTrip.span), now: .zero)
			let expectedBytes = Array("{\"DERPMap\":\(expected)}".utf8)
			let wanted = try ControlJSON.decode(MapResponse.self, from: expectedBytes.span)
			let actualJSON = try JSONDecoder().decode(
				ControlTestJSON.self,
				from: Data(ControlJSON.encode(state.snapshot.derpMap))
			)
			let expectedJSON = try JSONDecoder().decode(
				ControlTestJSON.self,
				from: Data(ControlJSON.encode(wanted.derpMap))
			)
			#expect(actualJSON == expectedJSON)
		}
	}
}
