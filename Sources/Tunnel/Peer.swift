// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import RuntimeSupport

// package: Swift Build's Darwin prelink localizes internal type descriptors that
// release cross-module optimization references; `package` keeps them linkable.
package struct Peer<C: Clock<Duration>>: ~Copyable, Sendable {
	var config: PeerConfig
	var session: Session<C>
	var handshake: Handshake<C>
	var unanswered: UnansweredData<C>
	var queue = PacketQueue()
	var registeredIDs = InlineArray<3, SessionID?>(repeating: nil)

	init(
		config: PeerConfig,
		epoch: ClockEpoch<C>
	) {
		self.config = config
		session = Session(epoch: epoch)
		handshake = Handshake(peerKey: config.key, epoch: epoch)
		unanswered = UnansweredData(epoch: epoch)
	}

	/// Offsets from the endpoint's epoch, merged without converting to instants.
	var nextDeadline: Deadline? {
		Deadline.earliest(
			Deadline.earliest(session.nextDeadline, handshake.nextDeadline),
			unanswered.nextDeadline
		)
	}

	mutating func registerIDs(in state: inout EndpointState) {
		let ids = session.receivingIDs
		let next: InlineArray<3, SessionID?> = [ids[0], ids[1], handshake.receivingID]
		// Every traffic batch settles its peer; the IDs change only on handshakes.
		// Rewriting unchanged entries was 1.9% of `tunnelDispatch.traffic16`.
		if next[0] == registeredIDs[0], next[1] == registeredIDs[1], next[2] == registeredIDs[2] { return }
		#if APPLE_26_SUBSTITUTES
			for index in registeredIDs.indices {
				let old = registeredIDs[index]
				if let old, old != next[0], old != next[1], old != next[2] {
					state.sessions.removeValue(forKey: old)
				}
			}
		#else
			for old in registeredIDs {
				if let old, old != next[0], old != next[1], old != next[2] {
					state.sessions.removeValue(forKey: old)
				}
			}
		#endif
		#if APPLE_26_SUBSTITUTES
			for index in next.indices {
				if let id = next[index] { state.sessions[id] = config.id }
			}
		#else
			for id in next { if let id { state.sessions[id] = config.id } }
		#endif
		registeredIDs = next
	}

	/// Handshake failures stay with this peer. Rust's initiation cannot fail, but
	/// checked DH rejects a low-order peer key: that peer is unusable, so drop its
	/// backlog rather than fail every other peer sharing the endpoint. `force`
	/// replaces a usable session that stopped answering (W9).
	mutating func maybeInitiate(
		state: inout EndpointState,
		unixTime: Duration,
		output: inout EndpointOutput,
		force: Bool = false
	) {
		guard !handshake.blocksInitiation, force || session.needsRotation else { return }
		do {
			if config.hybrid {
				let packet = try handshake.initiateHybrid(
					staticKey: state.key,
					senderID: state.allocateID(),
					timestamp: state.timestamps.next(unixTime: unixTime)
				)
				output.send(packet, to: config.id)
			} else {
				let packet = try handshake.initiate(
					staticKey: state.key,
					senderID: state.allocateID(),
					timestamp: state.timestamps.next(unixTime: unixTime)
				)
				output.send(Packet(packet.span), to: config.id)
			}
		} catch {
			// Retried on the next send; see the comment above.
			queue.clear()
		}
	}

	mutating func send(
		_ packets: consuming UniqueArray<Packet>,
		state: inout EndpointState,
		unixTime: Duration,
		output: inout EndpointOutput
	) {
		var packets = consume packets
		var sentData = false
		for index in 0..<packets.count {
			var packet = Packet.take(from: &packets[index])
			do {
				try packet.encrypt(using: &session)
				output.send(packet, to: config.id)
				sentData = true
			} catch {
				// No usable session, including one expiring mid-batch: hold the packet
				// for the handshake, as Rust queues on any session send failure.
				queue.append(packet)
			}
		}
		if sentData { unanswered.sentData() }
		maybeInitiate(state: &state, unixTime: unixTime, output: &output)
	}

	mutating func flush(
		confirm: Bool,
		output: inout EndpointOutput
	) {
		var pending = queue.drain()
		if pending.isEmpty, confirm { pending.append(Packet(Span())) }
		for index in 0..<pending.count {
			var packet = Packet.take(from: &pending[index])
			// The empty confirmation is a keepalive, which does not arm W9.
			let isData = !packet.bytes.isEmpty
			do {
				try packet.encrypt(using: &session)
				output.send(packet, to: config.id)
				if isData { unanswered.sentData() }
			} catch {
				// The session was activated just now; keep the packet for the next one.
				queue.append(packet)
			}
		}
	}

	/// wireguard-go's `SendPriorityMessage`, called where the initiator finishes
	/// a handshake and where the responder's session is confirmed (DX6). The
	/// message is ordinary data under the new session, so it arms W9.
	mutating func sendEstablishmentMessage(output: inout EndpointOutput) {
		guard let message = config.establishmentMessage, !message.isEmpty,
			message.count <= PeerConfig.maximumEstablishmentMessage
		else { return }
		var packet = Packet(message.span)
		do {
			try packet.encrypt(using: &session)
		} catch {
			// The session was activated just now; a failure leaves nothing to send.
			return
		}
		output.send(packet, to: config.id)
		unanswered.sentData()
	}

	mutating func receiveControl(
		_ packet: borrowing Packet,
		message: Message,
		state: inout EndpointState,
		output: inout EndpointOutput
	) {
		switch message {
		case .handshakeResponse where !config.hybrid, .hybridHandshakeResponse where config.hybrid:
			// The response must match the peer's current handshake type as well as
			// the attempt's, as in wireguard-go's `ConsumeMessageResponse`: an
			// attempt sent before a type change cannot finish, and its retry uses
			// the new type.
			let keys: HandshakeSession
			do {
				keys = try handshake.finish(packet: packet.bytes, staticKey: state.key, psk: config.psk)
			} catch {
				// An unauthenticated or stale response is dropped, as in Rust.
				return
			}
			unanswered.receivedAuthenticated()
			session.activate(keys)
			sendEstablishmentMessage(output: &output)
			flush(confirm: true, output: &output)
		case .cookieReply(let reply): handshake.receiveCookie(reply)
		default: break
		}
	}

	/// Returns whether an authenticated packet carried data: only data arms the
	/// passive keepalive, as wireguard-go's `timersDataReceived` (W4 amended).
	/// A keepalive still counts as a reply and may trigger a rekey.
	mutating func receiveTransport(
		_ incoming: consuming Packet,
		state: inout EndpointState,
		unixTime: Duration,
		output: inout EndpointOutput
	) -> Bool {
		var packet = consume incoming
		let id = TransportDataHeader(validated: packet.bytes).receiverID
		let ids = session.receivingIDs
		if id == ids[0] || id == ids[1] {
			do {
				try packet.decrypt(using: &session)
			} catch {
				// Unauthenticated, replayed or expired data is dropped, as in Rust.
				return false
			}
			unanswered.receivedAuthenticated()
			let carriedData = !packet.bytes.isEmpty
			output.deliver(packet, from: config.id)
			maybeInitiate(state: &state, unixTime: unixTime, output: &output)
			return carriedData
		} else if id == handshake.sessionID {
			// Expiry applies before confirmation even if the timer driver woke late.
			handshake.cleanupExpired()
			guard handshake.isActive else {
				queue.clear()
				return false
			}
			let confirmed: BidiSession<C>
			do {
				confirmed = try packet.confirm(using: &handshake)
			} catch {
				// Data that fails to authenticate cannot confirm the handshake; drop it, as in Rust.
				return false
			}
			unanswered.receivedAuthenticated()
			session.activate(confirmed)
			let carriedData = !packet.bytes.isEmpty
			output.deliver(packet, from: config.id)
			sendEstablishmentMessage(output: &output)
			flush(confirm: false, output: &output)
			return carriedData
		}
		return false
	}

	mutating func dispatch(
		now: Duration,
		state: inout EndpointState,
		unixTime: Duration,
		output: inout EndpointOutput
	) {
		if let deadline = handshake.nextDeadline, now >= deadline.start {
			if !handshake.hasPendingRetry {
				handshake.cleanupExpired()
				if !handshake.isActive { queue.clear() }
			} else {
				do {
					if config.hybrid {
						if let packet = try handshake.retryHybrid(
							staticKey: state.key,
							senderID: state.allocateID(),
							timestamp: state.timestamps.next(unixTime: unixTime)
						) {
							output.send(packet, to: config.id)
						}
					} else if let packet = try handshake.retry(
						staticKey: state.key,
						senderID: state.allocateID(),
						timestamp: state.timestamps.next(unixTime: unixTime)
					) {
						output.send(Packet(packet.span), to: config.id)
					}
				} catch {
					// A timed-out attempt, or an unusable peer key as in maybeInitiate.
					queue.clear()
				}
			}
		}
		// W9: an unanswered session may be one the peer no longer has.
		if unanswered.takeDue(now: now) {
			maybeInitiate(state: &state, unixTime: unixTime, output: &output, force: true)
		}
		do {
			if let packet = try session.sendKeepaliveIfDue() {
				output.send(Packet(packet.span), to: config.id)
			}
		} catch {
			// A keepalive is advisory; the next send or handshake recovers.
			return
		}
	}
}
