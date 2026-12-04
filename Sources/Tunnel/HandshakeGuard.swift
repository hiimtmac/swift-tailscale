// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Keys

/// The endpoint's defense against handshake floods, Go-led reference difference
/// W8. tailscale-rs runs Noise for every MAC1-valid initiation, and MAC1 needs
/// only the public node key, so any sender could make the endpoint (and the
/// dataplane actor it shares with transport data) pay two X25519 operations per
/// forged packet. As in wireguard-go, a burst of initiations puts the endpoint
/// under load for a second; meanwhile an initiation needs a MAC2 made with a
/// cookie bound to its source, or receives an encrypted cookie reply instead,
/// and each host is rate-limited. Without load nothing changes, and MAC2 is
/// ignored. The sender side (`MACSender`) already follows cookie replies.
///
/// `package` because `Endpoint` stores it: other modules that copy or destroy an
/// endpoint reference this type's metadata.
package struct HandshakeGuard<C: Clock<Duration>>: Sendable {
	/// wireguard-go is under load while 1024 / 8 initiations wait for its
	/// handshake workers; this endpoint processes initiations synchronously, so
	/// the same count arriving within one second is the trigger.
	static var loadThreshold: Int { 128 }
	/// `UnderLoadAfterTime`: load persists this long after the last trigger.
	static var loadDuration: Duration { .seconds(1) }
	/// `CookieRefreshTime`: the cookie secret, and so every issued cookie, expires.
	static var secretLifetime: Duration { .seconds(120) }
	/// `packetsPerSecond` and `packetsBurstable` of the per-host token bucket.
	static var packetCost: Duration { .milliseconds(50) }
	static var maximumTokens: Duration { packetCost * 5 }
	/// `garbageCollectTime`: idle buckets are dropped after this long.
	static var idleBucket: Duration { .seconds(1) }

	enum Decision {
		case process
		case drop
		case cookie(CookieReply)
	}

	private struct Bucket {
		var tokens: Duration
		var last: C.Instant
	}

	/// MAC1 verification for this endpoint's key, shared with `ReceivedHandshake`.
	let macs: MACReceiver
	private let encryptionKey: InlineArray<32, UInt8>
	private var secret: InlineArray<32, UInt8> = InlineArray(repeating: 0)
	private var secretSet: C.Instant?
	private var window: (start: C.Instant, count: Int)?
	private var underLoadUntil: C.Instant?
	private var buckets: [HandshakeSource: Bucket] = [:]
	private var lastSweep: C.Instant?

	init(localKey: NodePublicKey) {
		macs = MACReceiver(localKey: localKey)
		encryptionKey = localKey.cookieKey(label: cookieLabel)
	}

	/// Decides what to do with an initiation whose MAC1 has already verified.
	mutating func admit(
		_ packet: Span<UInt8>,
		senderID: SessionID,
		from source: HandshakeSource,
		now: C.Instant
	) -> Decision {
		precondition(packet.count >= 32)
		if let window, window.start.duration(to: now) < Self.loadDuration {
			self.window = (window.start, window.count + 1)
		} else {
			window = (now, 1)
		}
		if let window, window.count >= Self.loadThreshold {
			underLoadUntil = now.advanced(by: Self.loadDuration)
		}
		guard let underLoadUntil, now < underLoadUntil else { return .process }
		let offset = packet.count - 32
		let authenticated = packet.extracting(..<(offset + 16))
		guard let cookie = currentCookie(for: source, now: now),
			Blake2s128MAC.verify(packet.extracting((offset + 16)...), message: authenticated, key: cookie.span)
		else {
			let mac1 = InlineArray<16, UInt8> { packet[offset + $0] }
			return reply(to: senderID, mac1: mac1, source: source, now: now).map(Decision.cookie) ?? .drop
		}
		return allow(source.host, now: now) ? .process : .drop
	}

	/// The cookie a source holds now, or nil once the secret has expired
	/// (wireguard-go `CheckMAC2`).
	private func currentCookie(
		for source: HandshakeSource,
		now: C.Instant
	) -> InlineArray<16, UInt8>? {
		guard let secretSet, secretSet.duration(to: now) <= Self.secretLifetime else { return nil }
		return Blake2s128MAC.authenticate(source.cookieBytes.span, key: secret.span)
	}

	/// wireguard-go `CreateReply`: the source's cookie, sealed to the initiator
	/// with the initiation's MAC1 as associated data.
	private mutating func reply(
		to senderID: SessionID,
		mac1: InlineArray<16, UInt8>,
		source: HandshakeSource,
		now: C.Instant
	) -> CookieReply? {
		if currentCookie(for: source, now: now) == nil {
			secret = Self.randomBytes()
			secretSet = now
		}
		guard var cookie = currentCookie(for: source, now: now) else { return nil }
		var reply = CookieReply(receiverID: senderID)
		reply.nonce = Self.randomBytes()
		let tag: InlineArray<16, UInt8>
		do {
			var bytes = cookie.mutableSpan
			tag = try XChaCha20Poly1305.seal(
				key: encryptionKey,
				nonce: reply.nonce,
				authenticating: mac1.span,
				inPlace: &bytes
			)
		} catch {
			return nil
		}
		reply.cookieSealed = InlineArray { $0 < 16 ? cookie[$0] : tag[$0 - 16] }
		return reply
	}

	/// System randomness drawn eight bytes at a time: one generator call per word,
	/// not per byte, on every cookie reply.
	private static func randomBytes<let count: Int>() -> InlineArray<count, UInt8> {
		var generator = SystemRandomNumberGenerator()
		var word: UInt64 = 0
		return InlineArray { index in
			if index % 8 == 0 { word = generator.next() }
			return UInt8(truncatingIfNeeded: word >> (8 * (index % 8)))
		}
	}

	/// wireguard-go `Ratelimiter.Allow`: a token bucket per host.
	private mutating func allow(
		_ host: HandshakeSource,
		now: C.Instant
	) -> Bool {
		if lastSweep.map({ $0.duration(to: now) >= Self.idleBucket }) ?? true {
			buckets = buckets.filter { $0.value.last.duration(to: now) <= Self.idleBucket }
			lastSweep = now
		}
		guard var bucket = buckets[host] else {
			buckets[host] = Bucket(tokens: Self.maximumTokens - Self.packetCost, last: now)
			return true
		}
		bucket.tokens = min(bucket.tokens + bucket.last.duration(to: now), Self.maximumTokens)
		bucket.last = now
		let allowed = bucket.tokens > Self.packetCost
		if allowed { bucket.tokens -= Self.packetCost }
		buckets[host] = bucket
		return allowed
	}
}
