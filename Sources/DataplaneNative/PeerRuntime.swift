// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Structured Swift tasks replace the Tokio/Kameo actor bus.
package import BART
package import Compatibility
package import Control
package import ControlNative
package import Dataplane
package import Keys
import PacketFilter
import RuntimeSupport
package import Transport
package import Tunnel

import struct Disco.Endpoint

/// One isolation domain owns configuration and packet processing. Applying a
/// netmap has no suspension point, so packets cannot see a partly installed map.
package actor PeerRuntime<C: Clock<Duration>, Address: Hashable & Sendable & HandshakeSourceConvertible> {
	let nodeKey: NodePublicKey
	var disco: DiscoExchange<C>?
	let clock: C
	let overlay: OverlayTransportID
	let relayEndpoint: @Sendable (NodePublicKey) -> Address
	private(set) var routePolicy: PeerRoutePolicy
	/// The WireGuard pre-shared key for every peer. Control-plane nodes use the
	/// zero key, as Go and Rust do; Tailcat mixes its address secret here.
	let presharedKey: InlineArray<32, UInt8>
	/// Which peers use tailscale/wireguard-go's hybrid post-quantum handshake.
	let hybridHandshakes: HybridHandshakeSelection
	/// Whether this node advertises its disco key over TSMP when a session is
	/// established and applies peers' advertisements (DX6). Only control-plane
	/// nodes do; Tailcat derives its disco keys from node keys.
	let advertisesDiscoKeys: Bool
	/// This node's addresses from the latest map, for TSMP advertisements.
	var localAddresses: [IPAddress] = []
	/// Peers whose disco key changed since their last Pong (DX6); their direct
	/// traffic is mirrored to the relay until one arrives.
	var untrustedDiscoPeers: Set<Transport::PeerID> = []
	var plane: DataPlane<C, Address, BartFilter>
	var database = PeerDatabase()
	var derpTransports: [UInt32: UnderlayTransportID] = [:]
	var selectedPaths: [Transport::PeerID: UnderlayDestination<Address>] = [:]
	var generations: [Transport::PeerID: UInt64] = [:]
	var nextGeneration: UInt64 = 0
	var seenMap = false
	var started = false
	var stopped = false
	var nextWaiter: UInt64 = 0
	var lookups: [UInt64: AsyncStream<Void>.Continuation] = [:]
	var pings: [UInt64: AsyncStream<DiscoPingReply>.Continuation] = [:]
	var work: [UInt64: (peer: Transport::PeerID, end: AsyncStream<Void>.Continuation)] = [:]
	var observers: [UInt64: AsyncStream<Set<Transport::PeerID>>.Continuation] = [:]
	var pathObservers: [UInt64: PeerPathObserver] = [:]
	var publishedRevision: UInt64 = 0
	var publishedActivity: Set<Transport::PeerID> = []
	var timerWake: AsyncStream<Void>.Continuation?
	/// The deadline the waiting event timer is armed for; nil while it waits only for a wake.
	var timerDeadline: C.Instant?
	var pathPeers: [Transport::PeerID: PeerPath<C>] = [:]
	var discoveryEndpoints: [Endpoint] = []
	var discoveryWake: AsyncStream<Void>.Continuation?
	var discoveryStarted = false
	var nextDiscoveryRound: UInt64 = 0
	/// The default routes installed toward the selected exit node.
	package internal(set) var exitRoute = ExitRouteState()
	var exitRouteObservers: [UInt64: AsyncStream<ExitRouteState>.Continuation] = [:]

	package init(
		key: consuming NodePrivateKey,
		clock: C,
		overlay: OverlayTransportID,
		relayEndpoint: @escaping @Sendable (NodePublicKey) -> Address,
		routePolicy: PeerRoutePolicy = PeerRoutePolicy(acceptsSubnetRoutes: false),
		presharedKey: InlineArray<32, UInt8> = .init(repeating: 0),
		hybridHandshakes: HybridHandshakeSelection = .never,
		advertisesDiscoKeys: Bool = false
	) {
		nodeKey = key.publicKey
		self.clock = clock
		self.overlay = overlay
		self.relayEndpoint = relayEndpoint
		self.routePolicy = routePolicy
		self.presharedKey = presharedKey
		self.hybridHandshakes = hybridHandshakes
		self.advertisesDiscoKeys = advertisesDiscoKeys
		plane = DataPlane(key: key, clock: clock, filter: BartFilter())
	}

	package var peerCount: Int { database.count }
	package var activePeers: Set<Transport::PeerID> { plane.activity.peers }
	var peerWorkCount: Int { work.count }
	var pendingLookupCount: Int { lookups.count }

	/// ControlLifecycle already merges full/delta/patch updates, including empty
	/// replacement maps after reconnect. Consume that authoritative snapshot once.
	package func apply(_ update: ControlLifecycleUpdate) {
		apply(update.snapshot)
	}

	package func apply(_ snapshot: NetmapSnapshot) {
		guard !stopped, let local = snapshot.node else { return }
		let addresses = local.addresses.map(\.prefix.address)
		// Tunnel configurations carry a disco key advertisement from a local address.
		let localChanged = addresses != localAddresses
		localAddresses = addresses
		// Control IDs give reproducible insertion order. Rust hash-map iteration
		// leaves equal-prefix winner order unspecified; both store one route owner.
		// Node keys identify WireGuard peers, so the first claimant of a key wins and
		// later duplicates are dropped. Rust panics on such input; it must not crash.
		var accepted: [Control::Node] = []
		var claimedKeys = Set<NodePublicKey>()
		for controlID in snapshot.peers.keys.sorted() {
			let node = snapshot.peers[controlID]!
			if claimedKeys.insert(node.key).inserted { accepted.append(node) }
		}
		let retained = Set(accepted.map(\.stableId))
		var removals: [Transport::PeerID] = []
		database.forEachPeer { id, peer in
			if !retained.contains(peer.node.stableId) { removals.append(id) }
		}
		for id in removals {
			invalidate(id)
			database.remove(.id(id))
			plane.wireguard.removePeer(Tunnel::PeerID(id.rawValue))
			plane.activity.remove(id)
		}
		// Most maps change a few peers at most. A peer already holding the same
		// node keeps its indexes, work, tunnel peer and routes: re-applying every
		// peer took 12 ms per map with 1,000 peers.
		let updated = localChanged ? accepted : accepted.filter { !database.holds($0) }
		// Release every changed key first, so keys swapped between peers in one
		// snapshot never collide. A rekeyed tunnel peer is rebuilt in any case.
		for node in updated {
			if let old = database.get(.stableID(node.stableId)), old.node.key != node.key {
				plane.wireguard.removePeer(Tunnel::PeerID(old.id.rawValue))
			}
		}
		// A changed handshake type keeps the peer's sessions and takes effect on its
		// next handshake, as Go's `SetHybridHandshake` does.
		for node in updated {
			let old = database.get(.stableID(node.stableId))
			if let old, !PeerNode(old.node).hasSameWorkInputs(as: PeerNode(node)) {
				// Notify the addresses that existing connections used before replacement.
				invalidate(old.id)
			}
			let id = database.upsert(node)
			if generations[id] == nil {
				generations[id] = nextGeneration
				nextGeneration += 1
			}
			plane.wireguard.upsertPeer(tunnelConfig(for: node, id: id))
		}
		if !removals.isEmpty || !updated.isEmpty {
			// DX3/DX5: release cached agreements and Ping sources of removed or rekeyed peers.
			disco?.retainConfiguredPeers(in: database)
		}
		var incoming = Table<InboundOverlayRouter.Action>()
		for prefix in PeerNode(local).acceptedRoutes {
			incoming.insert(prefix, .toOverlay(overlay))
		}
		// Go counts the `service-host` addresses among this node's own
		// (`addServiceIPs`), whether or not control also lists them in AllowedIPs.
		for address in local.serviceAddressNames.keys {
			incoming.insert(IPPrefix(address, length: UInt8(address.byteCount * 8)), .toOverlay(overlay))
		}
		plane.inboundOverlay.replaceRoutes(incoming)
		snapshot.packetFilter.copyRules(to: &plane.filter)
		if !seenMap || !removals.isEmpty || !updated.isEmpty { rebuildRoutes() }
		seenMap = true
		for continuation in lookups.values { continuation.finish() }
		lookups.removeAll()
		changed()
		discoveryWake?.finish()
	}

	package func updateDERPTransports(_ transports: [UInt32: UnderlayTransportID]) {
		guard !stopped, transports != derpTransports else { return }
		derpTransports = transports
		rebuildRoutes()
		changed()
	}

	/// Installs a result from a scoped peer-work owner. It does
	/// not probe or choose paths. A stale result cannot resurrect a removed peer.
	@discardableResult
	package func selectUnderlay(
		_ route: UnderlayDestination<Address>?,
		for token: PeerWorkToken
	) -> Bool {
		guard !Task.isCancelled, isCurrent(token) else { return false }
		pathMayChange(token.peer, to: route)
		selectedPaths[token.peer] = route
		rebuildRoutes()
		changed()
		return true
	}

	func rebuildRoutes() {
		var outgoing = Table<OutboundOverlayRouter.Action>()
		var owners = Table<Transport::PeerID>()
		var underlay: [Transport::PeerID: UnderlayDestination<Address>] = [:]
		var mirrors: [Transport::PeerID: UnderlayDestination<Address>] = [:]
		var exit = ExitRouteState(stableID: routePolicy.exitNodeID)
		database.forEachPeer { id, peer in
			// Only routes this node accepts may claim packet sources: only the
			// selected exit node may originate traffic from arbitrary addresses (RT1).
			let routes = peer.node.routes(under: routePolicy)
			for prefix in routes { owners.insert(prefix, id) }
			// Go's magicsock `send` refuses an expired peer on every path, including
			// a direct one discovery chose; its packets are dropped here instead.
			guard !peer.node.expired else { return }
			let relay = peer.derpRegion.flatMap { region in
				derpTransports[region].map {
					UnderlayDestination(transport: $0, endpoint: relayEndpoint(peer.node.key))
				}
			}
			guard let destination = selectedPaths[id] ?? relay else { return }
			underlay[id] = destination
			if let relay, relay != destination { mirrors[id] = relay }
			for prefix in routes { outgoing.insert(prefix, .wireguard(id)) }
			if exit.stableID == peer.node.stableId {
				for prefix in routes where prefix.length == 0 {
					if prefix.address.isIPv4 { exit.ipv4 = true } else { exit.ipv6 = true }
				}
			}
		}
		plane.sourceOwners = owners
		plane.outboundOverlay.replaceRoutes(outgoing)
		plane.outboundUnderlay.routes = underlay
		plane.outboundUnderlay.mirrorRoutes = mirrors
		plane.outboundUnderlay.untrusted = untrustedDiscoPeers.filter { mirrors[$0] != nil }
		publishExitRoute(exit)
	}

	/// Applies a changed route policy to every peer's routes and source
	/// ownership, as Go reconfigures routes when `RouteAll` or the exit node
	/// changes. A new exit node's routes replace the previous one's in this
	/// actor turn, so no packet sees both or neither.
	package func updateRoutePolicy(_ policy: PeerRoutePolicy) {
		guard !stopped, policy != routePolicy else { return }
		routePolicy = policy
		rebuildRoutes()
		changed()
	}

	package func peerID(_ field: PeerIndex) -> Transport::PeerID? {
		database.lookup(field)
	}

	package func sourceOwner(_ address: IPAddress) -> Transport::PeerID? {
		plane.sourceOwners.lookup(address)
	}

	/// The outbound overlay route for `address`, nil when packets are dropped.
	package func outboundAction(_ address: IPAddress) -> OutboundOverlayRouter.Action? {
		plane.outboundOverlay.action(for: address)
	}

	package func tunnelKey(_ peer: Transport::PeerID) -> NodePublicKey? {
		plane.wireguard.peerKey(Tunnel::PeerID(peer.rawValue))
	}

	/// Whether the tunnel peer is configured for the hybrid handshake; nil when absent.
	package func tunnelUsesHybridHandshake(_ peer: Transport::PeerID) -> Bool? {
		plane.wireguard.peerConfig(Tunnel::PeerID(peer.rawValue))?.hybrid
	}

	package func underlayRoute(_ peer: Transport::PeerID) -> UnderlayDestination<Address>? {
		plane.outboundUnderlay.routes[peer]
	}

	/// Name lookup accepts trailing dots, as PeerTracker does. Before the first
	/// complete map, cancellation-aware waiters belong to their requesting tasks.
	package func peer(by field: PeerIndex) async -> Control::Node? {
		guard await ready() else { return nil }
		if case .name(var name) = field {
			while name.last == "." { name.removeLast() }
			return database.get(.name(name))?.node
		}
		return database.get(field)?.node
	}

	package func peers(accepting prefix: IPPrefix) async -> [Control::Node] {
		guard await ready() else { return [] }
		return database.peers(accepting: prefix).map(\.node)
	}

	func ready() async -> Bool {
		guard !Task.isCancelled, !stopped else { return false }
		if seenMap { return true }
		let id = allocateWaiter()
		let (stream, continuation) = AsyncStream<Void>.makeStream()
		lookups[id] = continuation
		defer { lookups.removeValue(forKey: id)?.finish() }
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
		return seenMap && !stopped && !Task.isCancelled
	}

	@specialized(where C == ContinuousClock, Address == DiscoAddress)
	package func processOutbound(
		_ packets: consuming UniqueArray<Packet>,
		unixTime: Duration
	) throws(PeerRuntimeError) -> OutboundResult<Address> {
		guard !stopped else { throw .stopped }
		defer { changed(afterTraffic: true) }
		return plane.processOutbound(packets, unixTime: unixTime)
	}

	@specialized(where C == ContinuousClock, Address == DiscoAddress)
	package func processInbound(
		_ packets: consuming UniqueArray<Packet>,
		from source: UnderlayDestination<Address>,
		unixTime: Duration
	) throws(PeerRuntimeError) -> InboundResult<Address> {
		guard !stopped else { throw .stopped }
		defer { changed(afterTraffic: true) }
		let result = plane.processInbound(packets, from: source, unixTime: unixTime)
		if advertisesDiscoKeys {
			for advertisement in result.discoAdvertisements { learnDiscoKey(advertisement) }
		}
		return result
	}

	@specialized(where C == ContinuousClock, Address == DiscoAddress)
	package func processEvents(
		unixTime: Duration
	) throws(PeerRuntimeError) -> PacketBatches<UnderlayDestination<Address>> {
		guard !stopped else { throw .stopped }
		defer { changed() }
		return plane.processEvents(unixTime: unixTime)
	}

	/// Packet traffic wakes the event timer only when it moves the next deadline
	/// earlier. Waking per batch made the timer task rebuild its stream, task group
	/// and sleep for every packet batch.
	@specialized(where C == ContinuousClock, Address == DiscoAddress)
	func changed(afterTraffic: Bool = false) {
		if !afterTraffic {
			timerWake?.finish()
		} else if let next = plane.takeTrafficDispatchRange()?.end, timerWake != nil,
			timerDeadline.map({ next < $0 }) ?? true
		{
			// The armed deadline came from a full scan; only peers with traffic since
			// can have moved earlier. Scanning every peer per batch cost O(peers).
			timerWake?.finish()
		}
		guard plane.activity.revision != publishedRevision else { return }
		publishedRevision = plane.activity.revision
		let current = plane.activity.peers
		guard current != publishedActivity else { return }
		publishedActivity = current
		var removedPath = false
		for peer in Array(pathPeers.keys) where !current.contains(peer) {
			removeDiscoveryPeer(peer)
			removedPath = true
		}
		if removedPath { rebuildRoutes() }
		discoveryWake?.finish()
		for continuation in observers.values { continuation.yield(current) }
	}

	func allocateWaiter() -> UInt64 {
		defer { nextWaiter += 1 }
		return nextWaiter
	}

	func invalidate(_ peer: Transport::PeerID) {
		untrustedDiscoPeers.remove(peer)
		pathMayChange(peer, to: nil)
		selectedPaths.removeValue(forKey: peer)
		removeDiscoveryPeer(peer)
		disco?.clear(peer)
		generations.removeValue(forKey: peer)
		for item in work.values where item.peer == peer { item.end.finish() }
	}

	func isCurrent(_ token: PeerWorkToken) -> Bool {
		!stopped && token.owner === self && generations[token.peer] == token.generation
	}
}
