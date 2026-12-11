// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Compatibility
package import Keys
package import PacketFilter
package import RuntimeSupport
package import Transport

package import Tunnel

/// Synchronous, nonblocking packet processing, exclusively owned by its caller.
/// PeerRuntime supplies actor isolation and structured timers; no I/O or task is hidden here.
package struct DataPlane<C: Clock<Duration>, Address: Hashable & HandshakeSourceConvertible, F: Filter & ~Copyable>:
	~Copyable
{
	package var wireguard: Tunnel::Endpoint<C>
	package var outboundOverlay = OutboundOverlayRouter()
	package var outboundUnderlay = OutboundUnderlayRouter<Address>()
	package var inboundOverlay = InboundOverlayRouter()
	package var sourceOwners = Table<Transport::PeerID>()
	package var filter: F
	/// Replies to the UDP flows this node sent, admitted without a grant (DP4).
	package var replyFlows = ReplyFlows()
	package var activity: PeerActivity<C>

	package init(
		key: consuming NodePrivateKey,
		clock: C,
		filter: consuming F
	) {
		wireguard = Tunnel::Endpoint(key: key, clock: clock)
		self.filter = filter
		activity = PeerActivity(clock: clock)
	}

	package var nextDispatchRange: TimeRange<C.Instant>? {
		Self.earliest(wireguard.nextDispatchRange, activity.nextDispatchRange)
	}

	/// Deadlines that traffic since the previous call can have moved: the tunnel
	/// peers it touched and peer activity. See `Endpoint.takeTrafficDispatchRange()`.
	package mutating func takeTrafficDispatchRange() -> TimeRange<C.Instant>? {
		Self.earliest(wireguard.takeTrafficDispatchRange(), activity.nextDispatchRange)
	}

	private static func earliest(
		_ tunnel: TimeRange<C.Instant>?,
		_ peers: TimeRange<C.Instant>?
	) -> TimeRange<C.Instant>? {
		guard let tunnel else { return peers }
		guard let peers else { return tunnel }
		return TimeRange(start: min(tunnel.start, peers.start), end: min(tunnel.end, peers.end))
	}

	// Retain the native packet specialization across the portable/driver boundary.
	@specialized(where C == ContinuousClock, Address == DiscoAddress, F == BartFilter)
	package mutating func processOutbound(
		_ packets: consuming UniqueArray<Packet>,
		unixTime: Duration
	) -> OutboundResult<Address> {
		let routed = outboundOverlay.route(packets)
		var batches = routed.toWireguard.takeBatches()
		var encrypted = PacketBatches<Transport::PeerID>()
		for index in batches.indices {
			activity.record(batches[index].destination)
			for position in batches[index].packets.indices {
				if let flow = batches[index].packets[position].inspect()?.udpFlow {
					replyFlows.record(flow.reversed)
				}
				let size = batches[index].packets[position].count
				// WireGuard pads plaintext to a multiple of 16 bytes.
				batches[index].packets[position].resize(to: (size + 15) / 16 * 16)
			}
			var output = wireguard.send(
				to: Tunnel::PeerID(batches[index].destination.rawValue),
				packets: exchange(&batches[index].packets, with: UniqueArray()),
				unixTime: unixTime
			)
			encrypted.collect(exchange(&output.toPeers, with: UniqueArray()))
		}
		var result = OutboundResult<Address>()
		result.toPeers = outboundUnderlay.route(encrypted.takeBatches())
		result.loopback = routed.loopback
		return result
	}

	@specialized(where C == ContinuousClock, Address == DiscoAddress, F == BartFilter)
	package mutating func processInbound(
		_ incoming: consuming UniqueArray<Packet>,
		from source: UnderlayDestination<Address>,
		unixTime: Duration
	) -> InboundResult<Address> {
		var input = consume incoming
		var wire = UniqueArray<Packet>()
		var result = InboundResult(source: source)
		for index in input.indices {
			let ident = input[index].identify()
			var packet = Packet.take(from: &input[index])
			packet.removeFirst(ident.payloadOffset)
			switch ident.type {
			case .disco: result.disco.append(packet, geneve: ident.geneve)
			case .stunBinding: result.stun.append(packet, geneve: ident.geneve)
			case .wireguard, .unknown: wire.append(packet)
			}
		}
		var output = wireguard.receive(wire, unixTime: unixTime, from: source.endpoint.handshakeSource)
		var accepted = UniqueArray<Packet>()
		var pongs: [(peer: Transport::PeerID, packet: [UInt8])] = []
		for index in output.toLocal.indices {
			let peer = Transport::PeerID(output.toLocal[index].peer.rawValue)
			guard let inspected = output.toLocal[index].packet.inspect(),
				sourceOwners.lookup(inspected.info.src) == peer
			else { continue }
			// DX6: Go's tstun consumes TSMP disco key advertisements before the
			// filter and drops them silently, applying only a non-zero key.
			if inspected.info.ipProto == .tsmp {
				if let advertisement = output.toLocal[index].packet.discoKeyAdvertisement() {
					if advertisement.key != DiscoPublicKey(bytes: InlineArray(repeating: 0)) {
						result.discoAdvertisements.append(DiscoKeyAdvertisement(peer: peer, key: advertisement.key))
					}
					continue
				}
				// Go answers `tailscale ping --tsmp` before the filter, too.
				if let ping = output.toLocal[index].packet.tsmpPing() {
					pongs.append((peer, ping.pong))
					continue
				}
			}
			// Replies skip the grants (DP3, DP4); the inbound router drops non-local destinations.
			guard inspected.isReply || admitsReplyFlow(inspected) || filter.matches(inspected.info) else { continue }
			var packet = Packet.take(from: &output.toLocal[index].packet)
			packet.resize(to: inspected.length)
			accepted.append(packet)
		}
		result.toLocal = inboundOverlay.route(accepted)
		var encrypted = PacketBatches<Transport::PeerID>()
		encrypted.collect(exchange(&output.toPeers, with: UniqueArray()))
		for pong in pongs {
			var packets = UniqueArray<Packet>()
			var packet = Packet(pong.packet.span)
			// WireGuard pads plaintext to a multiple of 16 bytes.
			packet.resize(to: (packet.count + 15) / 16 * 16)
			packets.append(packet)
			var reply = wireguard.send(to: Tunnel::PeerID(pong.peer.rawValue), packets: packets, unixTime: unixTime)
			encrypted.collect(exchange(&reply.toPeers, with: UniqueArray()))
		}
		activity.recordActivity(encrypted)
		result.toPeers = outboundUnderlay.route(encrypted.takeBatches())
		// Under-load cookie replies return to the sender, not to a configured peer (W8).
		for index in output.toSource.indices {
			result.toPeers.append(Packet.take(from: &output.toSource[index]), to: source)
		}
		return result
	}

	private mutating func admitsReplyFlow(_ inspected: PacketInspection) -> Bool {
		guard let flow = inspected.udpFlow else { return false }
		return replyFlows.admits(flow)
	}

	@specialized(where C == ContinuousClock, Address == DiscoAddress, F == BartFilter)
	package mutating func processEvents(unixTime: Duration) -> PacketBatches<UnderlayDestination<Address>> {
		var output = wireguard.dispatchEvents(unixTime: unixTime)
		var encrypted = PacketBatches<Transport::PeerID>()
		encrypted.collect(exchange(&output.toPeers, with: UniqueArray()))
		activity.recordActivity(encrypted)
		activity.dispatch()
		return outboundUnderlay.routeMirroringRetries(encrypted.takeBatches())
	}
}
extension DataPlane where F == DropAllFilter {
	package init(
		key: consuming NodePrivateKey,
		clock: C
	) {
		self.init(key: key, clock: clock, filter: DropAllFilter())
	}
}
extension DataPlane: Sendable where Address: Sendable, F: Sendable {}

extension Packet {
	fileprivate func identify() -> PacketIdent {
		PacketIdent.identify(bytes)
	}

	fileprivate func inspect() -> PacketInspection? {
		PacketInspection.inspect(bytes)
	}

	fileprivate func discoKeyAdvertisement() -> TSMPDiscoKeyAdvertisement? {
		TSMPDiscoKeyAdvertisement(packet: bytes)
	}

	fileprivate func tsmpPing() -> TSMPPingRequest? {
		TSMPPingRequest(packet: bytes)
	}
}

extension PacketBatches where Destination == Transport::PeerID {
	fileprivate mutating func collect(_ packets: consuming UniqueArray<PeerPacket>) {
		var packets = consume packets
		for index in packets.indices {
			let peer = Transport::PeerID(packets[index].peer.rawValue)
			append(Packet.take(from: &packets[index].packet), to: peer)
		}
	}
}

extension PeerActivity {
	fileprivate mutating func recordActivity(_ output: borrowing PacketBatches<Transport::PeerID>) {
		let batches = output.batches
		for index in batches.indices { record(batches[index].destination) }
	}
}
