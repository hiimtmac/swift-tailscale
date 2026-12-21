// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.106.3 ipn/ipnlocal/expiry_test.go with the same inputs and
// expected results; tailscale-rs has no counterpart.
import Keys
import PlatformFoundation
import Testing

@testable import Control

@Suite("ipn/ipnlocal expiry_test.go")
struct PeerExpiryTests {
	@Test("TestFlagExpiredPeers", arguments: FlagCase.allCases)
	func flagExpiredPeers(_ test: FlagCase) throws {
		let now = Duration.seconds(1_673_373_129)
		let past = now - .seconds(3_600)
		let future = now + .seconds(3_600)
		let beforeEpoch = PeerExpiry.epoch - .seconds(1)
		// Go's expected key: the zero key with the `[bad01]` prefix.
		let expiredKey = try NodePublicKey(
			text: "nodekey:6da774d5d7740000000000000000000000000000000000000000000000000000"
		)
		var expiry = PeerExpiry()
		let input: [Control::Node]
		var want: [Control::Node]
		switch test {
		case .noExpiry:
			expiry.observe(controlTime: try .unix(now), localNow: now)
			input = [try .peer(1, "foo", future), try .peer(2, "bar", future)]
			want = input
		case .expiry:
			expiry.observe(controlTime: try .unix(now), localNow: now)
			input = [try .peer(1, "foo", future), try .peer(2, "bar", past)]
			want = input
			want[1].expired = true
			want[1].key = expiredKey
		case .badControlTime:
			// The control time is before Go's epoch, so nothing is flagged.
			expiry.observe(controlTime: try .unix(beforeEpoch), localNow: now)
			input = [try .peer(1, "foo", future), try .peer(2, "bar", beforeEpoch - .seconds(3_600))]
			want = input
		case .taggedNode:
			expiry.observe(controlTime: try .unix(now), localNow: now)
			input = [try .peer(1, "foo", future), try .peer(2, "bar", nil)]
			want = input
		}
		var snapshot = NetmapSnapshot(peers: Dictionary(uniqueKeysWithValues: input.map { ($0.id, $0) }))
		expiry.flagExpiredPeers(in: &snapshot, localNow: now)
		for node in want {
			let got = try #require(snapshot.peers[node.id])
			#expect(got.expired == node.expired, "\(node.name)")
			#expect(got.key == node.key, "\(node.name)")
			#expect(got.endpoints == node.endpoints, "\(node.name)")
			#expect(got.homeDerp == node.homeDerp, "\(node.name)")
		}
	}

	@Test("TestFlagExpiredPeers: endpoints and the home DERP region are cleared")
	func flagClearsPaths() throws {
		let now = Duration.seconds(1_673_373_129)
		var peer = try Control::Node.peer(1, "foo", now - .seconds(1))
		peer.endpoints = [try SocketAddressText("192.0.2.1:41641")]
		peer.homeDerp = 7
		var snapshot = NetmapSnapshot(peers: [1: peer])
		PeerExpiry().flagExpiredPeers(in: &snapshot, localNow: now)
		let flagged = try #require(snapshot.peers[1])
		#expect(flagged.expired)
		#expect(flagged.endpoints.isEmpty)
		#expect(flagged.homeDerp == 0)
		// A key expiring exactly now is expired: Go tests `KeyExpiry.After(now)`.
		var exact = NetmapSnapshot(peers: [2: try .peer(2, "bar", now)])
		PeerExpiry().flagExpiredPeers(in: &exact, localNow: now)
		#expect(exact.peers[2]?.expired == true)
	}

	@Test("TestFlagExpiredPeers: a peer control already expired is left unchanged")
	func flagKeepsControlExpiredPeer() throws {
		let now = Duration.seconds(1_673_373_129)
		var peer = try Control::Node.peer(1, "foo", now - .seconds(3_600))
		peer.expired = true
		peer.homeDerp = 3
		var snapshot = NetmapSnapshot(peers: [1: peer])
		PeerExpiry().flagExpiredPeers(in: &snapshot, localNow: now)
		#expect(snapshot.peers[1]?.key == peer.key)
		#expect(snapshot.peers[1]?.homeDerp == 3)
	}

	@Test("TestNextPeerExpiry", arguments: NextCase.allCases)
	func nextPeerExpiry(_ test: NextCase) throws {
		let now = Duration.seconds(1_675_725_516)
		let past = now - .seconds(3_600)
		let future = now + .seconds(3_600)
		let moreFuture = now + .seconds(7_200)
		let (peers, local, want): ([Control::Node], Control::Node, Duration?) =
			switch test {
			case .noExpiry:
				(try [.peer(1, "foo", nil), .peer(2, "bar", nil)], try .peer(3, "self", nil), nil)
			case .futureExpiryFromPeer:
				(try [.peer(1, "foo", nil), .peer(2, "bar", future)], try .peer(3, "self", nil), future)
			case .futureExpiryFromSelf:
				(try [.peer(1, "foo", nil), .peer(2, "bar", nil)], try .peer(3, "self", future), future)
			case .futureExpiryFromMultiplePeers:
				(try [.peer(1, "foo", future), .peer(2, "bar", moreFuture)], try .peer(3, "self", nil), future)
			case .futureExpiryFromPeerAndSelf:
				(try [.peer(1, "foo", moreFuture)], try .peer(2, "self", future), future)
			case .onlySelf:
				([], try .peer(1, "self", future), future)
			case .peerAlreadyExpired:
				(try [.peer(1, "foo", past)], try .peer(2, "self", future), future)
			case .selfAlreadyExpired:
				(try [.peer(1, "foo", future)], try .peer(2, "self", past), future)
			case .allNodesAlreadyExpired:
				(try [.peer(1, "foo", past)], try .peer(2, "self", past), nil)
			}
		var snapshot = NetmapSnapshot(
			node: local,
			peers: Dictionary(uniqueKeysWithValues: peers.map { ($0.id, $0) })
		)
		let got = PeerExpiry().flagExpiredPeers(in: &snapshot, localNow: now)
		#expect(got == want)
		if let got { #expect(got >= now) }
	}

	@Test("TestNextPeerExpiry/ClockSkew")
	func nextPeerExpiryClockSkew() throws {
		let now = Duration.seconds(1_675_725_516)
		var expiry = PeerExpiry()
		// The local clock runs two hours fast.
		expiry.observe(controlTime: try .unix(now - .seconds(7_200)), localNow: now)
		#expect(expiry.clockDelta == .seconds(-7_200))
		var snapshot = NetmapSnapshot(peers: [1: try .peer(1, "foo", now - .seconds(3_600))])
		#expect(expiry.flagExpiredPeers(in: &snapshot, localNow: now) == now + .seconds(30))
		#expect(snapshot.peers[1]?.expired == false, "Not yet expired on control's clock")
	}

	@Test("onControlTime: a difference within a minute is ignored; a zero control time is not observed")
	func controlTimeDelta() throws {
		let now = Duration.seconds(1_675_725_516)
		var expiry = PeerExpiry()
		expiry.observe(controlTime: try .unix(now + .seconds(60)), localNow: now)
		#expect(expiry.clockDelta == .zero)
		expiry.observe(controlTime: try .unix(now + .seconds(61)), localNow: now)
		#expect(expiry.clockDelta == .seconds(61))
		expiry.observe(controlTime: .zero, localNow: now)
		#expect(expiry.clockDelta == .seconds(61))
		expiry.observe(controlTime: try .unix(now - .seconds(61)), localNow: now)
		#expect(expiry.clockDelta == .seconds(-61))
		// The skew-adjusted time decides expiry: control is 61 s behind.
		var snapshot = NetmapSnapshot(peers: [1: try .peer(1, "foo", now - .seconds(30))])
		expiry.flagExpiredPeers(in: &snapshot, localNow: now)
		#expect(snapshot.peers[1]?.expired == false)
	}

	enum FlagCase: String, CaseIterable, CustomTestStringConvertible {
		case noExpiry = "no_expiry"
		case expiry
		case badControlTime = "bad_ControlTime"
		case taggedNode = "tagged_node"
		var testDescription: String { rawValue }
	}

	enum NextCase: String, CaseIterable, CustomTestStringConvertible {
		case noExpiry = "no_expiry"
		case futureExpiryFromPeer = "future_expiry_from_peer"
		case futureExpiryFromSelf = "future_expiry_from_self"
		case futureExpiryFromMultiplePeers = "future_expiry_from_multiple_peers"
		case futureExpiryFromPeerAndSelf = "future_expiry_from_peer_and_self"
		case onlySelf = "only_self"
		case peerAlreadyExpired = "peer_already_expired"
		case selfAlreadyExpired = "self_already_expired"
		case allNodesAlreadyExpired = "all_nodes_already_expired"
		var testDescription: String { rawValue }
	}
}

@Suite("Control timestamps as Unix time")
struct ControlTimestampUnixTimeTests {
	@Test(
		"RFC 3339 spellings give Go's instant",
		arguments: [
			("1970-01-01T00:00:00Z", Duration.zero),
			("2023-01-10T17:51:06Z", Duration.seconds(1_673_373_066)),
			("2023-01-10T17:51:06.5Z", Duration.seconds(1_673_373_066) + .milliseconds(500)),
			("2023-01-10T17:51:06.123456789Z", Duration.seconds(1_673_373_066) + .nanoseconds(123_456_789)),
			("2023-01-10T19:51:06+02:00", Duration.seconds(1_673_373_066)),
			("2023-01-10T12:21:06-05:30", Duration.seconds(1_673_373_066)),
			("2024-02-29T00:00:00Z", Duration.seconds(1_709_164_800)),
			("1969-12-31T23:59:59Z", Duration.seconds(-1)),
			("0001-01-01T00:00:01Z", Duration.seconds(-62_135_596_799)),
		]
	)
	func instants(_ text: String, _ expected: Duration) throws {
		#expect(try ControlTimestamp(text).unixTime == expected)
	}

	@Test("Go's zero time never expires, in any spelling")
	func zero() throws {
		#expect(ControlTimestamp.zero.unixTime == nil)
		#expect(try ControlTimestamp("0001-01-01T02:00:00+02:00").unixTime == nil)
		#expect(try ControlTimestamp("0001-01-01T00:00:00.000Z").unixTime == nil)
	}

	@Test("Matches Foundation for canonical UTC text across leap and century years")
	func matchesFoundation() throws {
		for seconds in stride(from: Int64(-5_000_000_000), through: 10_000_000_000, by: 86_399_123) {
			let text = Date(timeIntervalSince1970: Double(seconds)).formatted(.iso8601)
			#expect(try ControlTimestamp(text).unixTime == .seconds(seconds), "\(text)")
		}
	}
}

extension ControlTimestamp {
	static func unix(_ time: Duration) throws -> Self {
		let seconds = time.components.seconds
		let text = Date(timeIntervalSince1970: Double(seconds)).formatted(.iso8601)
		return try Self(text)
	}
}

extension Control::Node {
	/// Go's test helper `n(id, name, expiry)`; nil is the zero expiry of a tagged node.
	static func peer(
		_ id: Int64,
		_ name: String,
		_ expiry: Duration?
	) throws -> Self {
		var node = Control::Node()
		node.id = id
		node.name = name
		node.keyExpiry = try expiry.map(ControlTimestamp.unix) ?? .zero
		return node
	}
}
