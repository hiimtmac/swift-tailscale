// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Control
import Dataplane
import Disco
import Keys
import Transport
import Tunnel

import struct Disco.Endpoint
import struct Disco.Packet

struct DiscoExchange<C: Clock<Duration>>: ~Copyable, Sendable {
	/// Most CallMeMaybe endpoints pinged per message; real advertisements list a few.
	static var callMeMaybeLimit: Int { 64 }
	/// Runtime-learned UDP sources remembered per peer: Go's addCandidateEndpoint
	/// pruning threshold (wgengine/magicsock/endpoint.go), enforced as a hard cap (DX5).
	static var candidateLimit: Int { 100 }
	/// Rust's SEEN_ENDPOINTS_TIMEOUT. Only an older source can make room in a full table.
	static var candidateLifetime: Duration { .seconds(30) }

	let key: DiscoKeyPair
	let nodeKey: NodePublicKey
	let clock: C
	private var pending: [DiscoTransaction: Probe] = [:]
	private var current: [Transport::PeerID: [Endpoint: DiscoTransaction]] = [:]
	/// Application pings are tracked apart from path discovery, so a ping can
	/// never replace or consume a discovery probe's transaction.
	private var pings: [DiscoTransaction: PingProbe] = [:]
	/// Per-peer NaCl agreements (DX3); bounded by the configured Disco keys.
	private var sharedKeys = DiscoSharedKeys()
	/// Go's per-candidate `lastGotPingTxID` (DX5): the latest Ping per UDP source.
	private var pingSources: [Transport::PeerID: [Endpoint: PingSource]] = [:]

	private struct PingSource: Sendable {
		let transaction: DiscoTransaction
		let at: C.Instant
	}

	private struct PingProbe: Sendable {
		let peer: Transport::PeerID
		let request: UInt64
		let path: DiscoPingPath
		let sent: C.Instant
	}

	private struct Probe: Sendable {
		let peer: Transport::PeerID
		let endpoint: Endpoint
		let sent: C.Instant
		let discoveryRound: UInt64?
		let deadline: C.Instant?
	}

	init(
		key: consuming DiscoKeyPair,
		nodeKey: NodePublicKey,
		clock: C
	) {
		self.key = key
		self.nodeKey = nodeKey
		self.clock = clock
	}

	var pendingCount: Int { pending.count }
	var pendingPingCount: Int { pings.count }
	var sharedKeyCount: Int { sharedKeys.count }
	var pingSourceCount: Int { pingSources.values.reduce(0) { $0 + $1.count } }

	/// Runs after every network map: agreements and remembered Ping sources of
	/// peers that are gone, or whose Disco key changed, are destroyed now (DX3,
	/// DX5), as Go sweeps `Conn.discoInfo` after a netmap.
	mutating func retainConfiguredPeers(in database: borrowing PeerDatabase) {
		sharedKeys.retain(configuredIn: database)
		for peer in Array(pingSources.keys) where database.lookup(.id(peer)) == nil {
			pingSources.removeValue(forKey: peer)
		}
	}

	/// Clears discovery probes only. Application pings end with their request,
	/// so a new discovery round cannot cancel one.
	mutating func clear(_ peer: Transport::PeerID) {
		guard let removed = current.removeValue(forKey: peer) else { return }
		for transaction in removed.values { pending.removeValue(forKey: transaction) }
	}

	/// A Ping for one application ping request; its Pong is reported as a
	/// `DiscoPingReply` with this request and path, not as discovery evidence.
	mutating func ping(
		to peer: Transport::PeerID,
		request: UInt64,
		path: DiscoPingPath,
		database: borrowing PeerDatabase
	) throws(DiscoExchangeError) -> Tunnel::Packet {
		guard let discoKey = database.discoKey(for: peer) else {
			throw .unknownPeer
		}
		var transaction = DiscoTransaction()
		while pending[transaction] != nil || pings[transaction] != nil { transaction = DiscoTransaction() }
		let packet = try ping(to: discoKey, transaction: transaction)
		pings[transaction] = PingProbe(peer: peer, request: request, path: path, sent: clock.now)
		return packet
	}

	mutating func endPing(_ request: UInt64) {
		pings = pings.filter { $0.value.request != request }
	}

	mutating func ping(
		to peer: Transport::PeerID,
		endpoint: Endpoint,
		database: borrowing PeerDatabase,
		discoveryRound: UInt64? = nil,
		deadline: C.Instant? = nil
	) throws(DiscoExchangeError) -> Tunnel::Packet {
		guard let discoKey = database.discoKey(for: peer) else {
			throw .unknownPeer
		}
		var transaction = DiscoTransaction()
		while pending[transaction] != nil { transaction = DiscoTransaction() }
		let packet = try ping(to: discoKey, transaction: transaction)
		if let old = current[peer]?[endpoint] { pending.removeValue(forKey: old) }
		current[peer, default: [:]][endpoint] = transaction
		pending[transaction] = Probe(
			peer: peer,
			endpoint: endpoint,
			sent: clock.now,
			discoveryRound: discoveryRound,
			deadline: deadline
		)
		return packet
	}

	private mutating func ping(
		to recipient: DiscoPublicKey,
		transaction: DiscoTransaction
	) throws(DiscoExchangeError) -> Tunnel::Packet {
		// Ping body: type and version bytes, 12-byte TxID, 32-byte node key.
		var body = UniqueArray<UInt8>(capacity: 46)
		do {
			try body.edit { output throws(WireError) in
				try Ping(transactionID: transaction.bytes, nodeKey: nodeKey, padding: .init())
					.write(to: &output)
			}
		} catch {
			throw .wire(error)
		}
		return try seal(body.span, to: recipient)
	}

	mutating func callMeMaybe(
		to peer: Transport::PeerID,
		endpoints: Span<Endpoint>,
		database: borrowing PeerDatabase
	) throws(DiscoExchangeError) -> Tunnel::Packet {
		guard let discoKey = database.discoKey(for: peer) else {
			throw .unknownPeer
		}
		var body = UniqueArray<UInt8>()
		do {
			try body.reserveCapacity(CallMeMaybe.encodedSize(endpointCount: endpoints.count))
			try body.edit { output throws(WireError) in
				try CallMeMaybe.write(endpoints: endpoints, to: &output)
			}
		} catch {
			throw .wire(error)
		}
		return try seal(body.span, to: discoKey)
	}

	mutating func receive(
		_ packet: borrowing Tunnel::Packet,
		from source: UnderlayDestination<DiscoAddress>,
		udpTransport: UnderlayTransportID,
		relayRegion: UInt16?,
		database: borrowing PeerDatabase,
		into output: inout DiscoExchangeResult
	) throws(DiscoExchangeError) {
		let bytes = packet.bytes
		let header: Header
		do { header = try Packet(bytes).header } catch {
			throw .wire(error)
		}
		guard let peer = database.get(.discoKey(header.senderPublicKey)) else { throw .unknownPeer }
		if case .relay(let node) = source.endpoint, node != peer.node.key { throw .wrongPeer }
		let authenticated: [UInt8]
		// DX3: the agreement is computed once per admitted peer and then reused.
		do { authenticated = try sharedKeys.open(bytes, from: header.senderPublicKey, using: key) } catch {
			throw .crypto(error)
		}
		let message: Plaintext
		do { message = try Plaintext(authenticated.span) } catch {
			throw .wire(error)
		}
		output.senders.append((peer: peer.id, key: header.senderPublicKey))
		if case .udp(let endpoint) = source.endpoint {
			output.observations.append(DiscoObservation(peer: peer.id, endpoint: endpoint))
		}
		switch message.type {
		case .ping:
			let ping: Ping
			do { ping = try message.ping() } catch {
				throw .wire(error)
			}
			// The authenticated Disco key selects the peer. Like Rust and Go's
			// unambiguous Disco-key fallback, never trust Ping.nodeKey as identity.
			let endpoint: Endpoint
			switch source.endpoint {
			case .udp(let observed):
				// DX5, Go's lastGotPingTxID: the same transaction from the same source is
				// a duplicate or a replay and gets no second Pong.
				guard !isRepeatedPing(DiscoTransaction(ping.transactionID), from: observed, peer: peer.id)
				else { return }
				endpoint = observed
			case .relay:
				// Approved D10 correction: Go encodes the receiving DERP region as a
				// synthetic endpoint. It is never a learned direct UDP candidate.
				guard let relayRegion else { return }
				// Go's tailcfg.DerpMagicIP; the port carries the DERP region ID.
				endpoint = Endpoint(address: .v4([127, 3, 3, 40]), port: relayRegion)
			}
			var body = UniqueArray<UInt8>(capacity: Pong.encodedSize)
			do {
				try body.edit { bytes throws(WireError) in
					try Pong(transactionID: ping.transactionID, source: endpoint).write(to: &bytes)
				}
			} catch {
				throw .wire(error)
			}
			try output.toPeers.append(seal(body.span, to: header.senderPublicKey), to: source)
		case .pong:
			let pong: Pong
			do { pong = try message.pong() } catch {
				throw .wire(error)
			}
			let transaction = DiscoTransaction(pong.transactionID)
			if let ping = pings[transaction], ping.peer == peer.id {
				pings.removeValue(forKey: transaction)
				output.pingReplies.append(
					DiscoPingReply(
						request: ping.request,
						peer: peer.id,
						path: ping.path,
						latency: ping.sent.duration(to: clock.now)
					)
				)
				return
			}
			guard let probe = pending[transaction], probe.peer == peer.id else { return }
			// DX4: as Go's handlePongConnLocked, a Pong that arrived over DERP is no
			// evidence that a UDP path works. The probe stays pending for the UDP reply.
			guard !source.endpoint.isRelay else { return }
			pending.removeValue(forKey: transaction)
			current[peer.id]?.removeValue(forKey: probe.endpoint)
			if current[peer.id]?.isEmpty == true { current.removeValue(forKey: peer.id) }
			if let deadline = probe.deadline, clock.now >= deadline { return }
			output.pongs.append(
				DiscoPong(
					peer: peer.id,
					endpoint: probe.endpoint,
					transport: source.transport,
					observedSource: pong.source,
					latency: probe.sent.duration(to: clock.now),
					discoveryRound: probe.discoveryRound
				)
			)
		case .callMeMaybe:
			guard source.endpoint.isRelay else { return }
			let endpoints: CallMeMaybe
			do { endpoints = try message.callMeMaybe() } catch {
				throw .wire(error)
			}
			// Rust's Disco responder sends untracked assistance Pings. Explicit
			// probes above own transaction state; discovery learns their UDP origins.
			// As in Go (endpoint.go handleCallMeMaybe), skip IPv6 link-local
			// candidates and ping each endpoint once. Swift also stops after
			// `callMeMaybeLimit` endpoints, so one relayed 64 KiB message cannot
			// trigger thousands of pings; Go and Rust have no cap. Reference
			// difference DX2, described in <doc:AuthenticatedDisco>.
			var pinged = Set<Endpoint>()
			for i in 0..<endpoints.count where pinged.count < Self.callMeMaybeLimit {
				let endpoint = endpoints[i]
				guard !endpoint.isIPv6LinkLocal, pinged.insert(endpoint).inserted else { continue }
				let packet = try ping(to: header.senderPublicKey, transaction: DiscoTransaction())
				output.toPeers.append(
					packet,
					to: .init(transport: udpTransport, endpoint: .udp(endpoint))
				)
			}
		default: break
		}
	}

	/// Go endpoint.go addCandidateEndpoint semantics with a hard bound: a full
	/// table first forgets sources older than `candidateLifetime`; a source beyond
	/// the limit is still answered, but not remembered.
	private mutating func isRepeatedPing(
		_ transaction: DiscoTransaction,
		from source: Endpoint,
		peer: Transport::PeerID
	) -> Bool {
		let now = clock.now
		var sources = pingSources.removeValue(forKey: peer) ?? [:]
		defer { pingSources[peer] = sources }
		if let last = sources[source] {
			sources[source] = PingSource(transaction: transaction, at: now)
			return last.transaction == transaction
		}
		if sources.count >= Self.candidateLimit {
			sources = sources.filter { $0.value.at.duration(to: now) <= Self.candidateLifetime }
		}
		if sources.count < Self.candidateLimit {
			sources[source] = PingSource(transaction: transaction, at: now)
		}
		return false
	}

	/// Seals only to admitted peers' Disco keys, so cached agreements stay
	/// within the configured set.
	private mutating func seal(
		_ bytes: Span<UInt8>,
		to recipient: DiscoPublicKey
	) throws(DiscoExchangeError) -> Tunnel::Packet {
		do {
			let sealed = try sharedKeys.seal(bytes, to: recipient, using: key)
			return Tunnel::Packet(sealed.span)
		} catch {
			throw .crypto(error)
		}
	}
}
