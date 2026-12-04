// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Per-peer hybrid handshake selection from control maps, after Go v1.106's
// `peerUsesHybridHandshakes` and `SyncDevicePeer` on `HandshakeTypeChanged`.
@testable import Control
@testable import ControlNative
@testable import DataplaneNative
import Keys
import Testing
import Transport

@Suite("Peer runtime hybrid handshake selection")
struct PeerRuntimeHybridSelectionTests {
	static func runtime(_ selection: HybridHandshakeSelection) -> PeerRuntime<DataplaneClock, NodePublicKey> {
		PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 },
			hybridHandshakes: selection
		)
	}

	static func peer(
		_ number: Int,
		cap: CapabilityVersion,
		disabled: Bool = false
	) throws -> Control::Node {
		var node = try Control::Node.peerNode(number)
		node.cap = cap
		if disabled { node.capMap = CapabilityMap([NodeCapability.disableHybridHandshakes.name: []]) }
		return node
	}

	@Test("Only a node advertising version 152 selects per peer")
	func advertisedVersion() {
		#expect(HybridHandshakeSelection.advertising(.v130) == .never)
		#expect(HybridHandshakeSelection.advertising(.v151) == .never)
		#expect(HybridHandshakeSelection.advertising(.hybridHandshakes) == .controlMap)
		// The node advertises 152, so it selects per peer as its Go peers do.
		#expect(HybridHandshakeSelection.advertising(.current) == .controlMap)
	}

	@Test("A full map selects the handshake per peer; fixed selections ignore the map")
	func fullMap() async throws {
		let nodes = try [
			Self.peer(1, cap: .v130),
			Self.peer(2, cap: .hybridHandshakes),
			Self.peer(3, cap: .hybridHandshakes, disabled: true),
		]
		let expected: [HybridHandshakeSelection: [Bool]] = [
			.controlMap: [false, true, false],
			.never: [false, false, false],
			.always: [true, true, true],
		]
		for (selection, hybrid) in expected {
			let runtime = Self.runtime(selection)
			try await runtime.apply(NetmapSnapshot.runtimeSnapshot(nodes))
			for (node, uses) in zip(nodes, hybrid) {
				let id = try #require(await runtime.peerID(.controlID(node.id)))
				#expect(await runtime.tunnelUsesHybridHandshake(id) == uses)
			}
		}
	}

	@Test("Merged deltas and patches upgrade, opt out and downgrade the same tunnel peer")
	func transitions() async throws {
		var state = NetmapState()
		var initial = MapResponse()
		initial.node = try Control::Node.peerNode(100)
		var peer = try Self.peer(1, cap: .v130)
		initial.peers = [peer]
		try state.apply(initial, now: .zero)
		let runtime = Self.runtime(.controlMap)
		await runtime.apply(
			ControlLifecycleUpdate(response: initial, snapshot: state.snapshot, replacesPrevious: true)
		)
		let id = try #require(await runtime.peerID(.controlID(1)))
		#expect(await runtime.tunnelUsesHybridHandshake(id) == false)

		func apply(_ delta: MapResponse) async throws {
			try state.apply(delta, now: .zero)
			await runtime.apply(
				ControlLifecycleUpdate(response: delta, snapshot: state.snapshot, replacesPrevious: false)
			)
			// The same key keeps its tunnel peer: only the handshake type changes.
			#expect(await runtime.peerID(.controlID(1)) == id)
			#expect(await runtime.tunnelKey(id) == peer.key)
		}
		var change = PeerChange()
		change.nodeId = 1
		change.cap = .hybridHandshakes
		var delta = MapResponse()
		delta.peersChangedPatch = [change]
		try await apply(delta)
		#expect(await runtime.tunnelUsesHybridHandshake(id) == true)

		change = PeerChange()
		change.nodeId = 1
		change.capMap = CapabilityMap([NodeCapability.disableHybridHandshakes.name: []])
		delta.peersChangedPatch = [change]
		try await apply(delta)
		#expect(await runtime.tunnelUsesHybridHandshake(id) == false)

		peer.cap = .hybridHandshakes
		delta = MapResponse()
		delta.peersChanged = [peer]
		try await apply(delta)
		#expect(await runtime.tunnelUsesHybridHandshake(id) == true)

		peer.cap = .v151
		delta.peersChanged = [peer]
		try await apply(delta)
		#expect(await runtime.tunnelUsesHybridHandshake(id) == false)
	}
}
