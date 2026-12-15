// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
package import Keys
package import RuntimeSupport

/// No-I/O, multi-peer WireGuard endpoint, exclusively owned by its event loop.
package struct Endpoint<C: Clock<Duration>>: ~Copyable, Sendable {
	private let clock: C
	/// Every peer's timers are offsets from this one origin, so the scan compares
	/// frozen `Duration` values and converts to instants once per query.
	private let epoch: ClockEpoch<C>
	/// Created on the first initiation: deriving the public key costs an X25519
	/// operation and allocations that endpoints receiving none should not pay.
	private var handshakes: HandshakeGuard<C>?
	private var state: EndpointState
	private var peers = UniqueArray<Peer<C>>()
	/// Each peer's `nextDeadline`, refreshed wherever this endpoint changes that
	/// peer, so the full scan reads compact offsets rather than every peer's timers.
	private var deadlines = UniqueArray<Deadline?>()
	private var indices: [PeerID: Int] = [:]
	private var keys: [NodePublicKey: PeerID] = [:]
	private var trafficDeadline: Deadline?

	package init(
		key: consuming NodePrivateKey,
		clock: C
	) {
		self.clock = clock
		epoch = ClockEpoch(clock: clock)
		state = EndpointState(key: key)
	}

	/// Node keys are unique: callers resolve duplicate control input first.
	@discardableResult
	package mutating func upsertPeer(_ config: PeerConfig) -> PeerConfig? {
		precondition(keys[config.key] == nil || keys[config.key] == config.id, "nodekey collision")
		keys[config.key] = config.id
		if let index = indices[config.id] {
			let old = peers[index].config
			if old.key != config.key {
				// Handshake, cookie and session state belong to the old identity. Rust
				// keeps them, leaving a rekeyed peer unreachable; replace the peer as
				// wireguard-go does. Approved difference W5, described in
				// `Sources/Tunnel/Tunnel.docc/TunnelEndpoint.md`.
				keys.removeValue(forKey: old.key)
				#if APPLE_26_SUBSTITUTES
					let idSpan = peers[index].registeredIDs.span
					for idPosition in idSpan.indices {
						let id = idSpan[idPosition]
						if let id { state.sessions.removeValue(forKey: id) }
					}
				#else
					for id in peers[index].registeredIDs { if let id { state.sessions.removeValue(forKey: id) } }
				#endif
				peers[index] = Peer(config: config, epoch: epoch)
				deadlines[index] = peers[index].nextDeadline
			} else {
				peers[index].config = config
			}
			return old
		}
		indices[config.id] = peers.count
		peers.append(Peer(config: config, epoch: epoch))
		deadlines.append(peers[peers.count - 1].nextDeadline)
		return nil
	}

	@discardableResult
	package mutating func removePeer(_ id: PeerID) -> Bool {
		guard let index = indices.removeValue(forKey: id) else { return false }
		let peer = peers.remove(at: index)
		deadlines.remove(at: index)
		keys.removeValue(forKey: peer.config.key)
		#if APPLE_26_SUBSTITUTES
			let idSpan = peer.registeredIDs.span
			for idIndex in idSpan.indices {
				let id = idSpan[idIndex]
				if let id { state.sessions.removeValue(forKey: id) }
			}
		#else
			for id in peer.registeredIDs { if let id { state.sessions.removeValue(forKey: id) } }
		#endif
		for position in index..<peers.count { indices[peers[position].config.id] = position }
		return true
	}

	package func peerKey(_ id: PeerID) -> NodePublicKey? {
		peerConfig(id)?.key
	}

	package func peerConfig(_ id: PeerID) -> PeerConfig? {
		guard let index = indices[id] else { return nil }
		return peers[index].config
	}

	package func peerID(_ key: NodePublicKey) -> PeerID? {
		keys[key]
	}

	package func peerID(forSession id: SessionID) -> PeerID? {
		state.sessions[id]
	}

	package var nextDispatchRange: TimeRange<C.Instant>? {
		@specialized(where C == ContinuousClock)
		get {
			assert(deadlinesAreCurrent, "a peer changed without refreshing its cached deadline")
			let deadlines = deadlines.span
			var result: Deadline?
			for index in deadlines.indices { result = Deadline.earliest(result, deadlines[index]) }
			guard let result else { return nil }
			return epoch.range(result)
		}
	}

	/// The earliest dispatch range among peers that sent or received since the
	/// previous call. Peers without traffic keep the deadlines a full
	/// `nextDispatchRange` scan already reported, so an event timer armed from that
	/// scan needs only this to decide whether traffic moved its deadline earlier,
	/// without scanning every configured peer per batch.
	@specialized(where C == ContinuousClock)
	package mutating func takeTrafficDispatchRange() -> TimeRange<C.Instant>? {
		guard let deadline = exchange(&trafficDeadline, with: nil) else { return nil }
		return epoch.range(deadline)
	}

	private mutating func settleTraffic(_ index: Int) {
		peers[index].registerIDs(in: &state)
		let deadline = peers[index].nextDeadline
		deadlines[index] = deadline
		trafficDeadline = Deadline.earliest(trafficDeadline, deadline)
	}

	/// Debug check that every path changing a peer refreshed `deadlines`.
	private var deadlinesAreCurrent: Bool {
		guard deadlines.count == peers.count else { return false }
		for index in 0..<peers.count where deadlines[index] != peers[index].nextDeadline { return false }
		return true
	}

	@specialized(where C == ContinuousClock)
	package mutating func send(
		to peer: PeerID,
		packets: consuming UniqueArray<Packet>,
		unixTime: Duration
	) -> EndpointOutput {
		var output = EndpointOutput()
		guard let index = indices[peer] else { return output }
		defer { settleTraffic(index) }
		peers[index].send(packets, state: &state, unixTime: unixTime, output: &output)
		return output
	}

	/// `source` is the underlay sender of the whole batch; only the under-load
	/// handshake defenses (W8) use it, and cookie replies go to it.
	@specialized(where C == ContinuousClock)
	package mutating func receive(
		_ incoming: consuming UniqueArray<Packet>,
		unixTime: Duration,
		from source: HandshakeSource = .unspecified
	) -> EndpointOutput {
		var output = EndpointOutput()
		var packets = consume incoming
		// Batches carry one or two receiver IDs, so a linear search over groups
		// replaces a per-batch dictionary.
		var groups = UniqueArray<PacketGroup>()
		// Rust handles all initiations first, then control before data in each ID bucket.
		for index in 0..<packets.count {
			guard let message = packets[index].messageForReceive() else { continue }
			if case .handshakeInitiation(let initiation) = message {
				receiveInitiation(packets[index], senderID: initiation.senderID, from: source, output: &output)
			} else if case .hybridHandshakeInitiation(let initiation) = message {
				receiveInitiation(packets[index], senderID: initiation.senderID, from: source, output: &output)
			} else if let id = message.receiverID, id.rawValue != 0 {
				if packets.count == 1 {
					// A single datagram needs no grouping dictionary or position buffers.
					guard let peerID = state.sessions[id], let peerIndex = indices[peerID] else {
						return output
					}
					defer { settleTraffic(peerIndex) }
					if case .transportDataHeader = message {
						if peers[peerIndex].receiveTransport(
							packets.removeLast(),
							state: &state,
							unixTime: unixTime,
							output: &output
						) {
							peers[peerIndex].session.receivedTransportBatch()
						}
					} else {
						peers[peerIndex].receiveControl(
							packets[index],
							message: message,
							state: &state,
							output: &output
						)
					}
					return output
				}
				var groupIndex = 0
				while groupIndex < groups.count, groups[groupIndex].id != id { groupIndex += 1 }
				if groupIndex == groups.count { groups.append(PacketGroup(id: id)) }
				if case .transportDataHeader = message {
					groups[groupIndex].transport.append(index)
				} else {
					groups[groupIndex].positions.append(index)
				}
			}
		}
		while !groups.isEmpty {
			let group = groups.removeLast()
			let id = group.id
			guard let peerID = state.sessions[id], let index = indices[peerID] else { continue }
			defer { settleTraffic(index) }
			for offset in 0..<group.positions.count {
				let position = group.positions[offset]
				guard let message = packets[position].messageForReceive() else { continue }
				peers[index].receiveControl(
					packets[position],
					message: message,
					state: &state,
					output: &output
				)
			}
			var receivedTransport = false
			for offset in 0..<group.transport.count {
				let packet = Packet.take(from: &packets[group.transport[offset]])
				let carriedData = peers[index].receiveTransport(
					packet,
					state: &state,
					unixTime: unixTime,
					output: &output
				)
				receivedTransport = receivedTransport || carriedData
			}
			if receivedTransport { peers[index].session.receivedTransportBatch() }
		}
		return output
	}

	private mutating func receiveInitiation(
		_ packet: borrowing Packet,
		senderID: SessionID,
		from source: HandshakeSource,
		output: inout EndpointOutput
	) {
		let bytes = packet.bytes
		// Taken out while in use so its rate-limit table is never copied.
		var defenses = handshakes.take() ?? HandshakeGuard(localKey: state.key.publicKey)
		defer { handshakes = defenses }
		// MAC1 needs no secret; it gates the load accounting before any Noise work.
		guard defenses.macs.verifyMACs(bytes) else { return }
		switch defenses.admit(bytes, senderID: senderID, from: source, now: clock.now) {
		case .process: break
		case .drop: return
		case .cookie(let reply):
			output.toSource.append(Packet(count: 64) { reply.append(to: &$0) })
			return
		}
		do {
			// The sender is identified before its payload is authenticated, so an
			// unknown sender costs no static-static agreement and a known one's
			// is reused, as in wireguard-go.
			let initiation = try ReceivedInitiation(packet: bytes, staticKey: state.key, macs: defenses.macs)
			guard let id = keys[initiation.peerStaticKey], let index = indices[id] else { return }
			// The peer's configured handshake type must match, as in wireguard-go.
			guard initiation.isHybrid == peers[index].config.hybrid else { return }
			let received = try peers[index].handshake.authenticate(initiation, staticKey: state.key)
			defer { settleTraffic(index) }
			let response: Packet
			if received.isHybrid {
				response = try peers[index].handshake.respondHybrid(
					to: received,
					senderID: state.allocateID(),
					psk: peers[index].config.psk
				)
			} else {
				let bytes = try peers[index].handshake.respond(
					to: received,
					senderID: state.allocateID(),
					psk: peers[index].config.psk
				)
				response = Packet(bytes.span)
			}
			// A consumed (authenticated, non-replayed) initiation answers W9, as in wireguard-go.
			peers[index].unanswered.receivedAuthenticated()
			output.send(response, to: id)
		} catch {
			// An invalid, unauthenticated or replayed initiation is dropped, as in Rust.
			return
		}
	}

	@specialized(where C == ContinuousClock)
	package mutating func dispatchEvents(unixTime: Duration) -> EndpointOutput {
		var output = EndpointOutput()
		let now = epoch.now
		for index in 0..<peers.count {
			defer {
				peers[index].registerIDs(in: &state)
				deadlines[index] = peers[index].nextDeadline
			}
			peers[index].dispatch(now: now, state: &state, unixTime: unixTime, output: &output)
		}
		return output
	}
}
