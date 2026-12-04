// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// WhoIs behavior from tailscale.com v1.104.5 ipn/ipnlocal (LocalBackend.WhoIs,
// nodeBackend.peerCapsLocked, capsAllowedForUnsignedPeer).
import Keys
import Netstack
import Testing

@testable import Control
@testable import Tailscale

@Suite("WhoIs and signed-in user", .timeLimit(.minutes(1)))
struct NodeWhoIsTests {
	@Test("WhoIs names the peer, its user and its granted capabilities")
	func whoIs() async throws {
		try await Self.withNode { node async throws in
			let alice = try #require(try await node.whoIs(IPAddress("100.64.0.2")))
			#expect(alice.node.id == 2)
			#expect(alice.user == alice.node.user)
			#expect(alice.user.loginName == "alice@example.com")
			#expect(alice.user.displayName == "Alice")
			#expect(alice.user.profilePictureURL == "https://example.com/a.png")
			#expect(alice.capabilities == ["example.com/cap/admin": [#"{"level":1}"#]])
			// IPv6 grants are evaluated toward this node's IPv6 address.
			#expect(try await node.whoIs(IPAddress("fd7a::2"))?.capabilities == [:])
			// Dual-stack servers report IPv4 clients as IPv4-mapped IPv6.
			#expect(try await node.whoIs(IPAddress("::ffff:100.64.0.2"))?.node.id == 2)
			#expect(try await node.whoIs(SocketEndpoint(address: IPAddress("100.64.0.2"), port: 443))?.node.id == 2)
		}
	}

	@Test("This node's own address and selfNode report the signed-in user")
	func signedInAs() async throws {
		try await Self.withNode { node async throws in
			#expect(try await node.selfNode().user?.loginName == "me@example.com")
			#expect(try await node.whoIs(IPAddress("100.64.0.1"))?.node.id == 1)
		}
	}

	@Test("Unknown addresses, subnet addresses and missing profiles answer nil")
	func unknown() async throws {
		try await Self.withNode { node async throws in
			#expect(try await node.whoIs(IPAddress("100.64.0.9")) == nil)
			#expect(try await node.whoIs(IPAddress("10.1.2.3")) == nil)
			// Go fails WhoIs when the owner's profile is missing.
			#expect(try await node.whoIs(IPAddress("100.64.0.3")) == nil)
			#expect(try await node.peer(tailnetIP: IPAddress("100.64.0.3"))?.user == nil)
		}
	}

	@Test("A peer outside tailnet lock holds only the ingress capability")
	func unsignedPeer() async throws {
		try await Self.withNode { node async throws in
			let funnel = try #require(try await node.whoIs(IPAddress("100.64.0.4")))
			#expect(funnel.capabilities == ["tailscale.com/cap/ingress": []])
		}
	}

	private static func withNode(_ body: @Sendable (TailscaleNode) async throws -> Void) async throws {
		let node = try TailscaleNode()
		let snapshot = try snapshot()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			try await body(node)
			await node.shutdown()
			try await group.waitForAll()
		}
	}

	private static func snapshot() throws -> NetmapSnapshot {
		let json = #"""
			{
			 "Node":{"ID":1,"StableID":"s1","Name":"me.example.ts.net.","User":10,
			  "Addresses":["100.64.0.1/32","fd7a::1/128"]},
			 "Peers":[
			  {"ID":2,"StableID":"s2","Name":"alice.example.ts.net.","User":20,"Key":"nodekey:0202020202020202020202020202020202020202020202020202020202020202",
			   "Addresses":["100.64.0.2/32","fd7a::2/128"],"AllowedIPs":["100.64.0.2/32","fd7a::2/128","10.1.2.0/24"]},
			  {"ID":3,"StableID":"s3","Name":"nobody.example.ts.net.","User":30,"Key":"nodekey:0303030303030303030303030303030303030303030303030303030303030303",
			   "Addresses":["100.64.0.3/32"]},
			  {"ID":4,"StableID":"s4","Name":"funnel.example.ts.net.","User":20,"UnsignedPeerAPIOnly":true,"Key":"nodekey:0404040404040404040404040404040404040404040404040404040404040404",
			   "Addresses":["100.64.0.4/32"]}
			 ],
			 "UserProfiles":[
			  {"ID":10,"LoginName":"me@example.com","DisplayName":"Me"},
			  {"ID":20,"LoginName":"alice@example.com","DisplayName":"Alice","ProfilePicURL":"https://example.com/a.png"}
			 ],
			 "PacketFilter":[
			  {"SrcIPs":["100.64.0.2"],"CapGrant":[{"Dsts":["100.64.0.1/32"],"CapMap":{"example.com/cap/admin":[{"level":1}]}}]},
			  {"SrcIPs":["100.64.0.4"],"CapGrant":[{"Dsts":["100.64.0.1/32"],"CapMap":{"tailscale.com/cap/ingress":null,"example.com/cap/admin":null}}]}
			 ]
			}
			"""#
		var state = NetmapState()
		let bytes = Array(json.utf8)
		try state.apply(ControlJSON.decode(MapResponse.self, from: bytes.span), now: .zero)
		return state.snapshot
	}
}
