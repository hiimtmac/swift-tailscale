// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
import Noise
package import RuntimeSupport

/// One peer's no-I/O handshake state. Initiating or responding successfully
/// replaces the previous attempt. Rejected input preserves it. ID allocation and
/// packet I/O belong to the endpoint. The caller drives nextDispatchRange.
package struct Handshake<C: Clock<Duration>>: ~Copyable, Sendable {
	private let epoch: ClockEpoch<C>
	private let peerKey: NodePublicKey
	private var cookies: MACSender<C>
	private var lastSeenTimestamp: TAI64N?
	// Swift 6.4 has no Optional.mutableRef. Optional chaining mutates a pending
	// Noise handshake in place, preserving its secrets on authentication failure.
	// Invariant: at most one of these two owners is present.
	private var initiated: Sent?
	private var responded: BidiSession<C>?
	/// W11: our own attempt's retry, kept while a tentative responder session
	/// awaits confirmation, as wireguard-go keeps its retransmit timer until a
	/// handshake completes. Present only with `responded`.
	private var carriedRetry: CarriedRetry?
	/// Epoch offset at which `responded` was created.
	private var respondedAt: Duration?
	/// The static-static agreement with `peerKey`, computed at the first
	/// handshake in either direction and reused by every later one, as
	/// wireguard-go's `precomputedStaticStatic`. It lives as long as this
	/// peer's handshake state, so a removed or re-keyed peer (W5) and a new
	/// local key (a new endpoint) never reuse it.
	private var staticSecret: SharedSecret?

	struct CarriedRetry: Sendable {
		let retryRange: Deadline
		/// The original attempt's failure deadline.
		let deadline: Duration
	}

	// package: Swift Build's Darwin prelink localizes internal type descriptors that
	// release cross-module optimization references; `package` keeps them linkable.
	package struct Sent: ~Copyable, Sendable {
		/// Exactly one of these is present: the attempt's handshake type.
		var noise: SentHandshake<Node>?
		var hybrid: HybridSentHandshake<Node>?
		let localID: SessionID
		let mac1: InlineArray<16, UInt8>
		let retryRange: Deadline
		/// Offset from the shared epoch after which the attempt fails.
		let deadline: Duration

		var isHybrid: Bool {
			switch hybrid {
			case .some: true
			case .none: false
			}
		}
	}

	package init(
		peerKey: NodePublicKey,
		clock: C
	) {
		self.init(peerKey: peerKey, epoch: ClockEpoch(clock: clock))
	}

	init(
		peerKey: NodePublicKey,
		epoch: ClockEpoch<C>
	) {
		self.epoch = epoch
		self.peerKey = peerKey
		cookies = MACSender(peerKey: peerKey, clock: epoch.clock)
	}

	/// Computes ``staticSecret`` if this is the peer's first handshake. A
	/// low-order peer key fails here, as its agreement did before caching.
	private mutating func prepareStaticSecret(staticKey: borrowing NodePrivateKey) throws(TunnelHandshakeError) {
		guard staticSecret == nil else { return }
		do { staticSecret = try staticKey.handshakeSecret(with: peerKey) } catch {
			throw .noise(error)
		}
	}

	/// Authenticates an initiation from this peer with the cached agreement.
	package mutating func authenticate(
		_ initiation: consuming ReceivedInitiation,
		staticKey: borrowing NodePrivateKey
	) throws(TunnelHandshakeError) -> ReceivedHandshake {
		guard initiation.peerStaticKey == peerKey else { throw .wrongPeer }
		try prepareStaticSecret(staticKey: staticKey)
		switch staticSecret {
		case .some(let secret): return try initiation.authenticate(staticSecret: secret)
		case .none: throw .wrongState
		}
	}

	/// Sleep until the end; another event may coalesce this wakeup at its start.
	/// Offsets from the shared epoch.
	var nextDeadline: Deadline? {
		switch initiated {
		case .some(let sent): return sent.retryRange
		case .none: break
		}
		switch responded {
		case .some(let session): return Deadline.earliest(carriedRetry?.retryRange, session.cleanupDeadline)
		case .none: return nil
		}
	}

	/// An attempt, sent or carried (W11), whose retry the timer drives.
	package var hasPendingRetry: Bool { initiated != nil || carriedRetry != nil }

	/// W11: whether a new initiation must wait. A sent attempt retries on its
	/// own timer. A tentative responder session blocks new initiations only
	/// for wireguard-go's `RekeyTimeout` (5 s); after that its confirmation is
	/// presumed lost and an initiation replaces it.
	package var blocksInitiation: Bool {
		if hasPendingRetry { return true }
		guard let respondedAt, responded != nil else { return false }
		return epoch.now < respondedAt + Self.rekeyTimeout
	}

	static var rekeyTimeout: Duration { .seconds(5) }

	package var nextDispatchRange: TimeRange<C.Instant>? {
		// Not `map(epoch.range)`: that closure boxes the epoch on every call.
		if let nextDeadline { epoch.range(nextDeadline) } else { nil }
	}

	package mutating func cleanupExpired() {
		if responded?.expired == true {
			responded = nil
			respondedAt = nil
			carriedRetry = nil
		}
	}

	/// Returns nil for an early poll. A due retry replaces Noise secrets and IDs,
	/// but retains the original attempt's failure deadline across every retry.
	package mutating func retry(
		staticKey: borrowing NodePrivateKey,
		senderID: SessionID,
		timestamp: TAI64N
	) throws(TunnelHandshakeError) -> InlineArray<148, UInt8>? {
		guard let deadline = try takeDueRetry() else { return nil }
		return try initiate(
			staticKey: staticKey,
			senderID: senderID,
			timestamp: timestamp,
			deadline: deadline
		)
	}

	/// As ``retry(staticKey:senderID:timestamp:)``, with a hybrid initiation
	/// marked as a retry (``HandshakeRetry``), as wireguard-go's timer retries are.
	package mutating func retryHybrid(
		staticKey: borrowing NodePrivateKey,
		senderID: SessionID,
		timestamp: TAI64N
	) throws(TunnelHandshakeError) -> Packet? {
		guard let deadline = try takeDueRetry() else { return nil }
		return try initiateHybrid(
			staticKey: staticKey,
			senderID: senderID,
			timestamp: timestamp,
			deadline: deadline,
			retry: true
		)
	}

	/// The failure deadline of a due retry, ending the current attempt; nil
	/// for an early poll.
	private mutating func takeDueRetry() throws(TunnelHandshakeError) -> Duration? {
		let deadline: Duration
		let range: Deadline
		if let sentDeadline = initiated?.deadline, let sentRange = initiated?.retryRange {
			deadline = sentDeadline
			range = sentRange
		} else if let carriedRetry {
			deadline = carriedRetry.deadline
			range = carriedRetry.retryRange
		} else {
			throw .wrongState
		}
		let now = epoch.now
		guard now >= range.start else { return nil }
		initiated = nil
		carriedRetry = nil
		guard now < deadline else { throw .timeout }
		return deadline
	}

	package var isActive: Bool { initiated != nil || responded != nil }
	var receivingID: SessionID? {
		switch initiated {
		case .some(let sent): return sent.localID
		case .none: return sessionID
		}
	}

	package var sessionID: SessionID? {
		switch responded {
		case .none: nil
		case .some(let session): session.localID
		}
	}

	package mutating func abandon() {
		initiated = nil
		responded = nil
		respondedAt = nil
		carriedRetry = nil
	}

	package mutating func initiate(
		staticKey: borrowing NodePrivateKey,
		senderID: SessionID,
		timestamp: TAI64N
	) throws(TunnelHandshakeError) -> InlineArray<148, UInt8> {
		try initiate(
			staticKey: staticKey,
			senderID: senderID,
			timestamp: timestamp,
			// wireguard-go's RekeyAttemptTime.
			deadline: epoch.now + .seconds(90)
		)
	}

	private mutating func initiate(
		staticKey: borrowing NodePrivateKey,
		senderID: SessionID,
		timestamp: TAI64N,
		deadline: Duration
	) throws(TunnelHandshakeError) -> InlineArray<148, UInt8> {
		let now = epoch.now
		var initiation = HandshakeInitiation(senderID: senderID)
		let noise: SentHandshake<Node>
		let prologue = wireGuardPrologue
		let payload = timestamp.bytes
		try prepareStaticSecret(staticKey: staticKey)
		switch staticSecret {
		case .none: throw .wrongState
		case .some(let secret):
			do {
				var bytes = initiation.noise.mutableSpan
				noise = try SentHandshake(
					pattern: .ikpsk2,
					staticKey: staticKey,
					staticSecret: secret,
					peerStaticKey: peerKey,
					prologue: prologue.span,
					payload: payload.span,
					output: &bytes
				)
			} catch {
				throw .noise(error)
			}
		}
		var packet = InlineArray<148, UInt8>(initializingWith: { initiation.append(to: &$0) })
		let mac1: InlineArray<16, UInt8>
		do {
			var bytes = packet.mutableSpan
			mac1 = cookies.writeMACs(to: &bytes)
		}
		initiated = Sent(
			noise: noise,
			hybrid: nil,
			localID: senderID,
			mac1: mac1,
			// Around wireguard-go's 5-second RekeyTimeout.
			retryRange: Deadline(start: now + .milliseconds(4500), end: now + .milliseconds(5500)),
			deadline: deadline
		)
		responded = nil
		respondedAt = nil
		carriedRetry = nil
		return packet
	}

	/// A 1,348-byte hybrid initiation (tailscale/wireguard-go's IKhfs+psk2
	/// handshake with ML-KEM-768). Replaces any attempt, as ``initiate(staticKey:senderID:timestamp:)``.
	package mutating func initiateHybrid(
		staticKey: borrowing NodePrivateKey,
		senderID: SessionID,
		timestamp: TAI64N
	) throws(TunnelHandshakeError) -> Packet {
		try initiateHybrid(
			staticKey: staticKey,
			senderID: senderID,
			timestamp: timestamp,
			deadline: epoch.now + .seconds(90),
			retry: false
		)
	}

	private mutating func initiateHybrid(
		staticKey: borrowing NodePrivateKey,
		senderID: SessionID,
		timestamp: TAI64N,
		deadline: Duration,
		retry: Bool
	) throws(TunnelHandshakeError) -> Packet {
		let now = epoch.now
		var initiation = HybridHandshakeInitiation(senderID: senderID)
		if retry { initiation.reserved[2] = 0x80 }
		let noise: HybridSentHandshake<Node>
		let prologue = wireGuardPrologue
		let payload = timestamp.bytes
		try prepareStaticSecret(staticKey: staticKey)
		switch staticSecret {
		case .none: throw .wrongState
		case .some(let secret):
			do {
				var bytes = initiation.noise.mutableSpan
				noise = try HybridSentHandshake(
					staticKey: staticKey,
					staticSecret: secret,
					peerStaticKey: peerKey,
					prologue: prologue.span,
					payload: payload.span,
					output: &bytes
				)
			} catch {
				throw .noise(error)
			}
		}
		var packet = Packet(count: HybridHandshakeInitiation.size) { initiation.append(to: &$0) }
		let mac1 = packet.writeMACs(with: cookies)
		initiated = Sent(
			noise: nil,
			hybrid: noise,
			localID: senderID,
			mac1: mac1,
			retryRange: Deadline(start: now + .milliseconds(4500), end: now + .milliseconds(5500)),
			deadline: deadline
		)
		responded = nil
		respondedAt = nil
		carriedRetry = nil
		return packet
	}

	package mutating func respond(
		to received: consuming ReceivedHandshake,
		senderID: SessionID,
		psk: InlineArray<32, UInt8>
	) throws(TunnelHandshakeError) -> InlineArray<92, UInt8> {
		try checkAcceptable(received)
		let timestamp = received.timestamp
		let peerID = received.senderID
		var response = HandshakeResponse(senderID: senderID, receiverID: peerID)
		let keys: Noise::Session
		switch consume received.kind {
		case .classic(let noise):
			do {
				var bytes = response.noise.mutableSpan
				keys = try noise.finish(psk: psk, output: &bytes)
			} catch {
				throw .noise(error)
			}
		case .hybrid: throw .wrongHandshakeType
		}
		var packet = InlineArray<92, UInt8>(initializingWith: { response.append(to: &$0) })
		do {
			var bytes = packet.mutableSpan
			cookies.writeMACs(to: &bytes)
		}
		carryRetry()
		responded = BidiSession(
			HandshakeSession(keys: keys, localID: senderID, peerID: peerID),
			epoch: epoch
		)
		respondedAt = epoch.now
		initiated = nil
		lastSeenTimestamp = timestamp
		return packet
	}

	/// The 1,196-byte response to a hybrid initiation, echoing its retry mark
	/// as wireguard-go does. Otherwise as ``respond(to:senderID:psk:)``.
	package mutating func respondHybrid(
		to received: consuming ReceivedHandshake,
		senderID: SessionID,
		psk: InlineArray<32, UInt8>
	) throws(TunnelHandshakeError) -> Packet {
		try checkAcceptable(received)
		let timestamp = received.timestamp
		let peerID = received.senderID
		var response = HybridHandshakeResponse(senderID: senderID, receiverID: peerID)
		if received.isRetry { response.reserved[2] = 0x80 }
		let keys: Noise::Session
		switch consume received.kind {
		case .classic: throw .wrongHandshakeType
		case .hybrid(let noise):
			do {
				var bytes = response.noise.mutableSpan
				keys = try noise.finish(psk: psk, output: &bytes)
			} catch {
				throw .noise(error)
			}
		}
		var packet = Packet(count: HybridHandshakeResponse.size) { response.append(to: &$0) }
		packet.writeMACs(with: cookies)
		carryRetry()
		responded = BidiSession(
			HandshakeSession(keys: keys, localID: senderID, peerID: peerID),
			epoch: epoch
		)
		respondedAt = epoch.now
		initiated = nil
		lastSeenTimestamp = timestamp
		return packet
	}

	/// W11: keep a sent attempt's retry, or an already carried one, across a
	/// response. The retry waits at least `RekeyTimeout` after this response, so
	/// the peer's confirmation can arrive before the retry replaces the new
	/// tentative session (Go keeps that keypair; this type keeps one owner).
	/// Each carry adds wireguard-go's 0–334 ms retransmit jitter, so two
	/// endpoints whose initiations crossed do not retry in lockstep.
	private mutating func carryRetry() {
		let range: Deadline
		let deadline: Duration
		if let sentRange = initiated?.retryRange, let sentDeadline = initiated?.deadline {
			range = sentRange
			deadline = sentDeadline
		} else if let carriedRetry {
			range = carriedRetry.retryRange
			deadline = carriedRetry.deadline
		} else {
			return
		}
		let jitter = Duration.milliseconds(Int64.random(in: 0..<Self.retryJitterMilliseconds))
		let start = max(range.start, epoch.now + Self.rekeyTimeout) + jitter
		carriedRetry = CarriedRetry(
			retryRange: Deadline(start: start, end: start + (range.end - range.start)),
			deadline: deadline
		)
	}

	/// wireguard-go's `RekeyTimeoutJitterMaxMs`.
	static var retryJitterMilliseconds: Int64 { 334 }

	private func checkAcceptable(_ received: borrowing ReceivedHandshake) throws(TunnelHandshakeError) {
		guard received.peerStaticKey == peerKey else { throw .wrongPeer }
		// Approved departure from the pinned Rust bug: authenticate first, then
		// require strict monotonicity and retain the latest accepted timestamp.
		if let lastSeenTimestamp, received.timestamp <= lastSeenTimestamp { throw .replayedTimestamp }
	}

	package mutating func finish(
		packet: Span<UInt8>,
		staticKey: borrowing NodePrivateKey,
		psk: InlineArray<32, UInt8>
	) throws(TunnelHandshakeError) -> HandshakeSession {
		guard let localID = initiated?.localID else { throw .wrongState }
		let message: Message
		do { message = try Message(packet) } catch {
			throw .invalidMessage
		}
		let receiverID: SessionID
		let peerID: SessionID
		switch message {
		case .handshakeResponse(let response):
			receiverID = response.receiverID
			peerID = response.senderID
		case .hybridHandshakeResponse(let response):
			receiverID = response.receiverID
			peerID = response.senderID
		default: throw .invalidMessage
		}
		guard receiverID == localID else { throw .wrongReceiver }
		guard MACReceiver(localKey: staticKey.publicKey).verifyMACs(packet) else { throw .invalidMAC }
		// No fallback between handshake types: a classic response cannot
		// finish a hybrid attempt, nor the reverse.
		let isHybrid: Bool
		if case .hybridHandshakeResponse = message { isHybrid = true } else { isHybrid = false }
		guard initiated?.isHybrid == isHybrid else { throw .wrongHandshakeType }
		let result: Noise::Session?
		do throws(HandshakeError) {
			switch message {
			case .handshakeResponse(let response):
				result = try initiated?.noise?.finish(packet: response.noise.span, staticKey: staticKey, psk: psk)
			case .hybridHandshakeResponse(let response):
				result = try initiated?.hybrid?.finish(packet: response.noise.span, staticKey: staticKey, psk: psk)
			default: result = nil
			}
		} catch {
			throw .noise(error)
		}
		guard let keys = consume result else { throw .wrongState }
		initiated = nil
		return HandshakeSession(keys: keys, localID: localID, peerID: peerID)
	}

	/// Authenticate the first real transport packet before promoting a responder.
	/// Failure preserves the tentative session. The returned owner retains the
	/// first packet's replay mark, so promotion cannot make that packet reusable.
	/// Plaintext occupies 16..<(packet.count - 16), as with ReceiveSession.decrypt.
	package mutating func confirm(inPlace packet: inout MutableSpan<UInt8>) throws(TransportError) -> BidiSession<C> {
		guard try responded?.decrypt(inPlace: &packet) != nil else { throw .noPendingSession }
		respondedAt = nil
		carriedRetry = nil
		return responded.take()!
	}

	@discardableResult
	package mutating func receiveCookie(_ reply: CookieReply) -> Bool {
		guard let localID = initiated?.localID, localID == reply.receiverID,
			let mac1 = initiated?.mac1
		else { return false }
		return cookies.receiveCookie(reply, handshakeMAC: mac1)
	}
}
