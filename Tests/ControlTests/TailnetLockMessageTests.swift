// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import PacketFilter
import Testing

@testable import Control
@testable import ControlNative

@Suite("Tailnet Lock control messages")
struct TailnetLockMessageTests {
	private static func map(_ json: String) throws -> MapResponse {
		let bytes = Array(json.utf8)
		return try ControlJSON.decode(MapResponse.self, from: bytes.span)
	}

	@Test("Requests use Go's field names and base64 updates, and omit what is unused")
	func requests() throws {
		let key = NodeKeyPair().publicKey
		var request = TailnetLockRequest(nodeKey: key)
		request.head = "HEAD"
		let prefix =
			#"{"Version":\#(CapabilityVersion.current.rawValue),"NodeKey":"\#(key.description)","Head":"HEAD""#
		#expect(try String(decoding: ControlJSON.encode(request), as: UTF8.self) == prefix + "}")
		request.ancestors = ["A", "B"]
		request.missingUpdates = [JSONBytes([1, 2, 3])]
		#expect(
			try String(decoding: ControlJSON.encode(request), as: UTF8.self) == prefix
				+ #","Ancestors":["A","B"],"MissingAUMs":["AQID"]}"#
		)
	}

	@Test("Every response field is optional")
	func responses() throws {
		let full = Array(
			#"{"GenesisAUM":"AQID","DisablementSecret":"BA==","Head":"H","Ancestors":["A"],"MissingAUMs":["BQ==",""]}"#
				.utf8
		)
		let response = try ControlJSON.decode(TailnetLockResponse.self, from: full.span)
		#expect(response.genesis?.bytes == [1, 2, 3] && response.disablementSecret?.bytes == [4])
		#expect(response.head == "H" && response.ancestors == ["A"])
		#expect(response.missingUpdates?.map(\.bytes) == [[5], []])
		let empty = Array("{}".utf8)
		let absent = try ControlJSON.decode(TailnetLockResponse.self, from: empty.span)
		#expect(absent.genesis == nil && absent.head.isEmpty && absent.missingUpdates == nil)
	}

	@Test("A map without lock information keeps the last head; Disabled replaces it")
	func netmap() throws {
		var state = NetmapState()
		#expect(state.snapshot.tailnetLock == nil)
		try state.apply(Self.map(#"{"Node":{},"TKAInfo":{"Head":"H1"}}"#), now: .now)
		try state.apply(Self.map(#"{"Domain":"example.com"}"#), now: .now)
		#expect(state.snapshot.tailnetLock?.head == "H1" && state.snapshot.tailnetLock?.disabled == false)
		try state.apply(Self.map(#"{"TKAInfo":{"Disabled":true}}"#), now: .now)
		#expect(state.snapshot.tailnetLock?.disabled == true)
	}

	@Test(
		"packetFilterPermitsUnlockedNodes: a filter that admits an unsigned peer is not used",
		arguments: [
			("100.64.0.1/32", true, false), ("100.64.0.0/24", true, false), ("100.64.0.2/32", true, true),
			("100.64.0.1/32", false, true),
		]
	)
	func unsignedPeers(
		source: String,
		isUnsigned: Bool,
		isKept: Bool
	) throws {
		let rule = Array(
			#"{"SrcIPs":["\#(source)"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}"#.utf8
		)
		var peer = Node()
		peer.id = 1
		peer.addresses = [try IPPrefixText("100.64.0.1/32")]
		peer.unsignedPeerApiOnly = isUnsigned
		var response = MapResponse()
		response.node = Node()
		response.peers = [peer]
		response.packetFilter = [try ControlJSON.decode(FilterRule.self, from: rule.span)]
		var state = NetmapState()
		try state.apply(response, now: .now)
		var snapshot = state.snapshot
		let everyone = [try IPPrefixText("0.0.0.0/0").prefix]
		#expect(snapshot.packetFilter.admits(anyOf: everyone))
		snapshot.dropFilterAdmittingUnsignedPeers()
		#expect(snapshot.packetFilter.admits(anyOf: everyone) == isKept)
		#expect(snapshot.peers.count == 1)
	}

	@Test("The head set before a session is in its first map request")
	func reportedHead() async throws {
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		try await lifecycle.updateTailnetLockHead("H1")
		#expect(await lifecycle.request.tkaHead == "H1")
		let encoded = try await String(decoding: ControlJSON.encode(lifecycle.request), as: UTF8.self)
		#expect(encoded.contains(#""TKAHead":"H1""#))
	}
}
