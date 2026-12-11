// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import Keys
import NIOCore
import PacketFilter
import Testing

@testable import Control

@Suite("Control map polling")
struct MapPollingTests {
	@Test("Streaming and update-only requests preserve selected Rust defaults")
	func requests() throws {
		let node = NodePublicKey(bytes: InlineArray(repeating: 1))
		let disco = DiscoPublicKey(bytes: InlineArray(repeating: 2))
		let config = RegistrationConfiguration(hostname: "swift-node", clientName: "test")
		let stream = ControlMapPolling.request(configuration: config, nodeKey: node, discoKey: disco)
		#expect(stream.version == .current)
		#expect(stream.stream && stream.keepAlive && !stream.omitPeers)
		#expect(stream.compress.isEmpty)
		#expect(stream.nodeKey == node && stream.discoKey == disco)
		#expect(stream.hostInfo?.hostname == "swift-node")
		#expect(stream.hostInfo?.app == "swift-tailscale (test)")
		#expect(stream.hostInfo?.requestTags == nil)
		let tagged = ControlMapPolling.request(
			configuration: RegistrationConfiguration(tags: ["tag:server"]),
			nodeKey: node,
			discoKey: disco
		)
		#expect(tagged.hostInfo?.requestTags == ["tag:server"])
		let update = ControlMapPolling.request(
			configuration: config,
			nodeKey: node,
			discoKey: disco,
			stream: false
		)
		#expect(!update.stream && !update.keepAlive && update.omitPeers)
		#expect(try ControlEndpoint("https://example.com/custom/").mapPath == "/custom/machine/map")
	}

	@Test("Length framing accepts every split and coalesced records")
	func fragmentation() throws {
		let bytes = framed(#"{"Node":{"ID":1}}"#) + framed(#"{"KeepAlive":true}"#)
		for split in 0...bytes.count {
			var decoder = MapFrameDecoder()
			var first = ByteBuffer(bytes: bytes.prefix(split))
			var second = ByteBuffer(bytes: bytes.dropFirst(split))
			var responses: [MapResponse] = []
			while let response = try decoder.next(from: &first) { responses.append(response) }
			while let response = try decoder.next(from: &second) { responses.append(response) }
			try decoder.finish()
			#expect(responses.count == 2)
			#expect(responses.first?.node?.id == 1)
			#expect(responses.last?.keepAlive == true)
		}
	}

	@Test("Truncated headers, bodies and invalid JSON fail explicitly")
	func malformed() throws {
		for bytes in [[UInt8](repeating: 0, count: 3), [4, 0, 0, 0, 123]] {
			var decoder = MapFrameDecoder()
			var input = ByteBuffer(bytes: bytes)
			#expect(try decoder.next(from: &input) == nil)
			#expect(throws: MapPollingError.truncatedResponse) { try decoder.finish() }
		}
		for bytes in [[UInt8](repeating: 0, count: 4), framed("{")] {
			var decoder = MapFrameDecoder()
			var input = ByteBuffer(bytes: bytes)
			#expect(throws: MapPollingError.invalidResponse) { try decoder.next(from: &input) }
		}
		var decoder = MapFrameDecoder()
		// Go v1.104.2's 256 MiB frame cap: the largest accepted length waits for its
		// body without allocating it; one byte more is rejected outright.
		var largest = ByteBuffer(bytes: [0, 0, 0, 16])
		#expect(try decoder.next(from: &largest) == nil)
		#expect(decoder.bufferedBytes == 0)  // Never allocate the advertised length eagerly.
		var oversized = MapFrameDecoder()
		var hugeHeader = ByteBuffer(bytes: [1, 0, 0, 16])
		#expect(throws: MapPollingError.invalidResponse) { try oversized.next(from: &hugeHeader) }
		#expect(oversized.bufferedBytes == 0)
	}

	@Test("Full maps replace peers; deltas remove, upsert, then patch existing peers")
	func peerUpdates() throws {
		var state = NetmapState()
		let initial = try decode(#"{"Node":{"ID":1},"Peers":[{"ID":2},{"ID":3}]}"#)
		try state.apply(initial, now: .zero)
		let retained = state.snapshot
		try state.apply(
			decode(
				#"{"PeersRemoved":[2,99],"PeersChanged":[{"ID":3,"Name":"changed"},{"ID":4}],"PeersChangedPatch":[{"NodeID":3,"DERPRegion":42,"Endpoints":["127.0.0.1:1234"]},{"NodeID":99,"DERPRegion":1}]}"#
			),
			now: .zero
		)
		#expect(Set(state.snapshot.peers.keys) == [3, 4])
		#expect(state.snapshot.peers[3]?.name == "changed")
		#expect(state.snapshot.peers[3]?.homeDerp == 42)
		#expect(state.snapshot.peers[3]?.endpoints.first?.text == "127.0.0.1:1234")
		#expect(Set(retained.peers.keys) == [2, 3])
		#expect(retained.peers[3]?.homeDerp == 0)
		try state.apply(decode(#"{"Peers":[{"ID":5}],"PeersRemoved":[5]}"#), now: .zero)
		#expect(Set(state.snapshot.peers.keys) == [5])
		// Go treats empty Peers as a delta, unlike Rust's Some(empty) replacement.
		try state.apply(decode(#"{"Peers":[],"PeersRemoved":[5]}"#), now: .zero)
		#expect(state.snapshot.peers.isEmpty)
	}

	@Test("Go patch ordering preserves independent seen/online fields and explicit empty endpoints")
	func patches() throws {
		var state = NetmapState()
		try state.apply(
			decode(#"{"Node":{},"Peers":[{"ID":2,"Online":true,"Endpoints":["127.0.0.1:1"]}]}"#),
			now: .zero
		)
		let now = try ControlTimestamp("2026-10-12T12:00:00Z")
		try state.apply(
			decode(
				#"{"PeerSeenChange":{"2":true},"OnlineChange":{"2":false},"PeersChangedPatch":[{"NodeID":2,"Endpoints":[],"Cap":130}]}"#
			),
			now: now
		)
		#expect(state.snapshot.peers[2]?.lastSeen == now)
		#expect(state.snapshot.peers[2]?.online == false)
		#expect(state.snapshot.peers[2]?.endpoints.isEmpty == true)
		#expect(state.snapshot.peers[2]?.cap == .v130)
		try state.apply(
			decode(#"{"PeerSeenChange":{"2":false},"PeersChangedPatch":[{"NodeID":2,"Online":true}]}"#),
			now: now
		)
		#expect(state.snapshot.peers[2]?.lastSeen == nil)
		#expect(state.snapshot.peers[2]?.online == true)
	}

	@Test("Keep-alives cannot change peers or grants; the initial map requires self Node")
	func keepAlive() throws {
		var state = NetmapState()
		try state.apply(decode(#"{"KeepAlive":true,"Peers":[{"ID":9}]}"#), now: .zero)
		#expect(state.snapshot.peers.isEmpty)
		#expect(throws: MapPollingError.missingInitialNode) {
			try state.apply(decode(#"{"Peers":[{"ID":9}]}"#), now: .zero)
		}
		#expect(state.snapshot.peers.isEmpty)
		try state.apply(decode(#"{"Node":{},"Peers":[{"ID":2}]}"#), now: .zero)
		try state.apply(decode(#"{"KeepAlive":true,"PeersRemoved":[2]}"#), now: .zero)
		#expect(state.snapshot.peers[2] != nil)
	}

	@Test("Control domain survives partial maps and changes only on a nonempty map update")
	func domain() throws {
		var state = NetmapState()
		try state.apply(decode(#"{"Node":{},"Domain":"example.org"}"#), now: .zero)
		let retained = state.snapshot
		#expect(retained.domain == "example.org")
		try state.apply(decode(#"{"PeersChanged":[{"ID":2}]}"#), now: .zero)
		#expect(state.snapshot.domain == "example.org")
		try state.apply(decode(#"{"Domain":""}"#), now: .zero)
		#expect(state.snapshot.domain == "example.org")
		try state.apply(decode(#"{"KeepAlive":true,"Domain":"ignored.example.org"}"#), now: .zero)
		#expect(state.snapshot.domain == "example.org")
		try state.apply(decode(#"{"Domain":"replacement.example.org"}"#), now: .zero)
		#expect(state.snapshot.domain == "replacement.example.org")
		#expect(retained.domain == "example.org")
		#expect(NetmapState().snapshot.domain == nil)
	}

	@Test("Packet filter changes reach an executable consumer and retain snapshot isolation")
	func filters() throws {
		var state = NetmapState()
		let packet = try PacketInfo(
			src: IPAddressText("100.64.0.1").address,
			dst: IPAddressText("100.64.0.2").address,
			ipProto: .tcp,
			port: 80
		)
		#expect(!state.snapshot.packetFilter.matches(packet))
		try state.apply(
			decode(
				#"{"Node":{},"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":80,"Last":80}}]}]}"#
			),
			now: .zero
		)
		#expect(state.snapshot.packetFilter.matches(packet))
		let retained = state.snapshot
		try state.apply(decode(#"{"PacketFilters":{"*":null}}"#), now: .zero)
		#expect(!state.snapshot.packetFilter.matches(packet))
		#expect(retained.packetFilter.matches(packet))
	}

	@Test("Named grants replace/remove independently, and Go reserves the wildcard name")
	func namedFilters() throws {
		var state = NetmapState()
		try state.apply(decode(#"{"Node":{}}"#), now: .zero)
		let rule = #"{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":80,"Last":80}}]}"#
		let packet = try PacketInfo(
			src: IPAddressText("100.64.0.1").address,
			dst: IPAddressText("100.64.0.2").address,
			ipProto: .tcp,
			port: 80
		)
		try state.apply(decode("{\"PacketFilters\":{\"*\":[\(rule)]}}"), now: .zero)
		#expect(!state.snapshot.packetFilter.matches(packet))
		try state.apply(decode("{\"PacketFilters\":{\"web\":[\(rule)]}}"), now: .zero)
		#expect(state.snapshot.packetFilter.matchFor(packet) == "web")
		try state.apply(decode(#"{"PacketFilters":{"unrelated":null}}"#), now: .zero)
		#expect(state.snapshot.packetFilter.matches(packet))
		try state.apply(decode(#"{"PacketFilters":{"web":[]}}"#), now: .zero)
		#expect(!state.snapshot.packetFilter.matches(packet))
		try state.apply(
			decode("{\"PacketFilter\":[\(rule)],\"PacketFilters\":{\"*\":null}}"),
			now: .zero
		)
		#expect(!state.snapshot.packetFilter.matches(packet))
	}

	@Test("All optional peer patch fields reach consumers; zero scalar fields preserve old values")
	func keyAndCapabilityPatches() throws {
		var state = NetmapState()
		let key = NodePublicKey(bytes: InlineArray(repeating: 3))
		let disco = DiscoPublicKey(bytes: InlineArray(repeating: 4))
		try state.apply(decode(#"{"Node":{},"Peers":[{"ID":2,"Cap":129,"HomeDERP":42}]}"#), now: .zero)
		var patch = PeerChange()
		patch.nodeId = 2
		patch.key = key
		patch.discoKey = disco
		patch.keyExpiry = try ControlTimestamp("2030-01-01T00:00:00Z")
		patch.keySignature = try ControlJSON.decode(JSONBytes.self, from: Array(#""AQID""#.utf8).span)
		patch.capMap = try ControlJSON.decode(
			CapabilityMap.self,
			from: Array(#"{"test":[{"allow":true}]}"#.utf8).span
		)
		patch.online = false
		var response = MapResponse()
		response.peersChangedPatch = [patch]
		try state.apply(response, now: .zero)
		let peer = try #require(state.snapshot.peers[2])
		#expect(peer.key == key)
		#expect(peer.discoKey == disco)
		#expect(peer.keyExpiry == patch.keyExpiry)
		#expect(peer.keySignature == patch.keySignature)
		#expect(peer.capMap == patch.capMap)
		#expect(peer.cap.rawValue == 129 && peer.homeDerp == 42)
		#expect(peer.online == false)
	}

	private func decode(_ text: String) throws(ControlJSONError) -> MapResponse {
		try ControlJSON.decode(MapResponse.self, from: Array(text.utf8).span)
	}

	private func framed(_ text: String) -> [UInt8] {
		var bytes = ByteBuffer()
		bytes.writeInteger(UInt32(text.utf8.count), endianness: .little)
		bytes.writeString(text)
		return Array(bytes.readableBytesView)
	}
}
