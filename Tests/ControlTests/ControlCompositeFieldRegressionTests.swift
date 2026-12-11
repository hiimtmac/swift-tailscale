// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Regression behavior established against Foundation before the New Codable migration.
import Control
import Testing

@Suite("Control composite wire fields")
struct ControlCompositeFieldRegressionTests {
	@Test(
		"Legacy capability names override their map entries regardless of field order",
		arguments: [
			#"{"Caps":["x"],"CapMap":{"x":[1],"y":[2]}}"#,
			#"{"CapMap":{"x":[1],"y":[2]},"Caps":["x"]}"#,
			#"{"Caps":["y"],"CapMap":{"x":[1],"y":[2]},"Caps":["x"]}"#,
		]
	)
	func legacyCaps(_ text: String) throws {
		let grant = try CapGrant.decodeFixture(text)
		#expect(grant.peerCaps["x"] == [])
		#expect(grant.peerCaps["y"]?.map(\.text) == ["2"])
	}

	@Test("Null resets the legacy list without deleting the independent capability map")
	func nullCaps() throws {
		let grant = try CapGrant.decodeFixture(
			#"{"Caps":["x"],"CapMap":{"x":[1]},"Caps":null}"#
		)
		#expect(grant.peerCaps["x"]?.map(\.text) == ["1"])
	}

	@Test(
		"Endpoint address and type arrays retain independent replacement order",
		arguments: [
			#"{"EndpointTypes":[1,2],"Endpoints":["127.0.0.1:1"],"Endpoints":["127.0.0.2:2","127.0.0.3:3"]}"#,
			#"{"Endpoints":["127.0.0.2:2","127.0.0.3:3"],"EndpointTypes":[99],"EndpointTypes":[1,2]}"#,
			#"{"EndpointTypes":[1,2],"Endpoints":["127.0.0.1:1"],"Endpoints":null,"Endpoints":["127.0.0.2:2","127.0.0.3:3"]}"#,
		]
	)
	func endpointOrder(_ text: String) throws {
		let request = try MapRequest.decodeFixture(text)
		#expect(request.version.rawValue == 0)
		#expect(request.endpoints.map { $0.address.text } == ["127.0.0.2:2", "127.0.0.3:3"])
		#expect(request.endpoints.map { $0.type.rawValue } == [1, 2])
	}

	@Test("Null endpoint types reset the array and restore unknown types")
	func nullEndpointTypes() throws {
		let request = try MapRequest.decodeFixture(
			#"{"EndpointTypes":[1],"Endpoints":["127.0.0.1:1"],"EndpointTypes":null}"#
		)
		#expect(request.endpoints.map { $0.type.rawValue } == [0])
	}
}
