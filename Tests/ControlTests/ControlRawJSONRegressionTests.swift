// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Testing

@Suite("Control opaque JSON source ordering")
struct ControlRawJSONRegressionTests {
	@Test("Duplicate parents merge while each opaque fragment keeps its exact spelling")
	func duplicateParents() throws {
		let first = #"{ "number" : 1.000e+10000, "escaped" : "a\u0062" }"#
		let second = #"[ -0, 2e-10000, {"same":1,"same":2} ]"#
		let text = """
			{"unknown":{"CapMap":{"x":[999]}},
			 "Node":{"Name":"first","CapMap":{"x":[\(first)]}},
			 "node":{"ID":7,"CAPMAP":{"y":[\(second)]}}}
			"""
		let map = try MapResponse.decodeFixture(text)
		let node = try #require(map.node)
		#expect(node.name == "first" && node.id == 7)
		#expect(node.capMap.values["x"]?.first?.text == first)
		#expect(node.capMap.values["y"]?.first?.text == second)
		let encoded = try ControlJSON.encode(map)
		let roundtrip = try ControlJSON.decode(MapResponse.self, from: encoded.span)
		#expect(roundtrip.node?.capMap == node.capMap)
	}

	@Test("Null resets optional parents and repeated map fields")
	func nullResets() throws {
		let text =
			#"{"Node":{"ID":3,"CapMap":{"discard":[1e10000]}},"Node":null,"Node":{"CapMap":{"x":[0]},"CapMap":null,"CapMap":{"x":[ 2.00 ],"empty":null}}}"#
		let node = try #require(MapResponse.decodeFixture(text).node)
		#expect(node.id == 0)
		#expect(node.capMap.values.keys.sorted() == ["empty", "x"])
		#expect(node.capMap.values["x"]?.first?.text == "2.00")
		#expect(node.capMap.values["empty"] == [])
	}

	@Test("Duplicate capability keys replace arrays without losing later element ranges")
	func duplicateKeys() throws {
		let text =
			#"{"Peers":[{"CapMap":{"x":[{"discard":1}],"\u0078":[ [1, 2], null, "\u0061", -0 ]}},{"CapMap":{"x":[{"keep" : 3}]}}],"unknown":[1e10000]}"#
		let peers = try #require(MapResponse.decodeFixture(text).peers)
		#expect(peers.count == 2)
		#expect(peers[0].capMap.values["x"]?.map(\.text) == ["[1, 2]", "null", #""\u0061""#, "-0"])
		#expect(peers[1].capMap.values["x"]?.first?.text == #"{"keep" : 3}"#)
	}

	@Test("Opaque root values exclude surrounding whitespace and preserve internal whitespace")
	func rootAndEncoding() throws {
		let fragments = [#"{ "x" : [ 1e10000, -0 ] }"#, #""\u0061""#, "null", "1.000"]
		for fragment in fragments {
			let raw = try RawJSON(" \n\t" + fragment + "\r ")
			#expect(raw.text == fragment)
			#expect(try ControlJSON.encode(raw) == Array(fragment.utf8))
		}
		var node = Node()
		node.capMap = try CapabilityMap([
			"1": [RawJSON(fragments[0])],
			"quoted\"key": [RawJSON(fragments[1]), RawJSON(fragments[2])],
			"empty": [],
		])
		let encoded = try ControlJSON.encode(node)
		let decoded = try ControlJSON.decode(Node.self, from: encoded.span)
		#expect(decoded.capMap == node.capMap)
	}

	@Test(
		"Earlier invalid duplicates still reject even when later values replace them",
		arguments: [
			#"{"Node":{"ID":9223372036854775808},"Node":null,"Node":{"ID":1}}"#,
			#"{"Node":{"CapMap":{"x":[01]}},"Node":null}"#,
			#"{"Node":{"CapMap":{"x":true,"x":[]}}}"#,
			#"{"Peers":[{"CapMap":{"x":[1e+]}}],"Peers":[]}"#,
			#"{"ignored":{"a":1,x":2},"Node":null}"#,
		]
	)
	func earlierErrors(_ text: String) {
		#expect(throws: ControlJSONError.invalidJSON) { try MapResponse.decodeFixture(text) }
	}
}
