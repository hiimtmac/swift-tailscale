// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
import Noise

/// An authenticated initiation awaiting peer lookup and timestamp policy.
/// The input stays unchanged; only an owned copy of the Noise fields is decrypted.
package struct ReceivedHandshake: ~Copyable, Sendable {
	enum Kind: ~Copyable, Sendable {
		case classic(Noise::ReceivedHandshake<Node>)
		case hybrid(Noise::HybridReceivedHandshake<Node>)
	}

	let senderID: SessionID
	/// `var` only so `respond` can consume it: Xcode Swift 6.4.2 release builds
	/// reject consuming a noncopyable `let` field ("copy of noncopyable typed value").
	var kind: Kind
	package let timestamp: TAI64N
	package let peerStaticKey: NodePublicKey
	/// A hybrid initiation the sender marked as a retry; the response echoes it.
	package let isRetry: Bool

	package var isHybrid: Bool {
		switch kind {
		case .classic: false
		case .hybrid: true
		}
	}

	/// `macs` is the endpoint's receiver for `staticKey`, so the public key is
	/// derived once per endpoint rather than once per initiation. This computes
	/// the static-static agreement; an endpoint instead completes a
	/// ``ReceivedInitiation`` with its peer's cached one.
	package init(
		packet: Span<UInt8>,
		staticKey: borrowing NodePrivateKey,
		macs: MACReceiver? = nil
	) throws(TunnelHandshakeError) {
		let initiation = try ReceivedInitiation(packet: packet, staticKey: staticKey, macs: macs)
		let staticSecret: SharedSecret
		do { staticSecret = try staticKey.handshakeSecret(with: initiation.peerStaticKey) } catch {
			throw .noise(error)
		}
		self = try initiation.authenticate(staticSecret: staticSecret)
	}

	init(
		senderID: SessionID,
		kind: consuming Kind,
		timestamp: TAI64N,
		peerStaticKey: NodePublicKey,
		isRetry: Bool
	) {
		self.senderID = senderID
		self.kind = kind
		self.timestamp = timestamp
		self.peerStaticKey = peerStaticKey
		self.isRetry = isRetry
	}
}

/// An initiation with valid MACs and a decrypted sender identity, before its
/// payload is authenticated. The endpoint looks the sender up first, so an
/// unknown sender costs no static-static agreement, and a known one's is
/// computed once and reused (wireguard-go's `precomputedStaticStatic`).
package struct ReceivedInitiation: ~Copyable, Sendable {
	enum Kind: ~Copyable, Sendable {
		case classic(Noise::InitiationIdentity<Node>, HandshakeInitiation)
		case hybrid(Noise::HybridInitiationIdentity<Node>, HybridHandshakeInitiation)
	}

	var kind: Kind
	package let peerStaticKey: NodePublicKey

	package var isHybrid: Bool {
		switch kind {
		case .classic: false
		case .hybrid: true
		}
	}

	package init(
		packet: Span<UInt8>,
		staticKey: borrowing NodePrivateKey,
		macs: MACReceiver? = nil
	) throws(TunnelHandshakeError) {
		let message: Message
		do { message = try Message(packet) } catch {
			throw .invalidMessage
		}
		let prologue = wireGuardPrologue
		switch message {
		case .handshakeInitiation(var initiation):
			guard (macs ?? MACReceiver(localKey: staticKey.publicKey)).verifyMACs(packet) else { throw .invalidMAC }
			let identity: Noise::InitiationIdentity<Node>
			do {
				var bytes = initiation.noise.mutableSpan
				identity = try Noise::InitiationIdentity(
					pattern: .ikpsk2,
					packet: &bytes,
					payloadCount: 12,
					prologue: prologue.span,
					staticKey: staticKey
				)
			} catch {
				throw .noise(error)
			}
			peerStaticKey = identity.peerStaticKey
			kind = .classic(identity, initiation)
		case .hybridHandshakeInitiation(var initiation):
			guard (macs ?? MACReceiver(localKey: staticKey.publicKey)).verifyMACs(packet) else { throw .invalidMAC }
			let identity: Noise::HybridInitiationIdentity<Node>
			do {
				var bytes = initiation.noise.mutableSpan
				identity = try Noise::HybridInitiationIdentity(
					packet: &bytes,
					payloadCount: 12,
					prologue: prologue.span,
					staticKey: staticKey
				)
			} catch {
				throw .noise(error)
			}
			peerStaticKey = identity.peerStaticKey
			kind = .hybrid(identity, initiation)
		default:
			throw .invalidMessage
		}
	}

	/// Authenticates the payload with this node's agreement with
	/// ``peerStaticKey``.
	package consuming func authenticate(
		staticSecret: borrowing SharedSecret
	) throws(TunnelHandshakeError) -> ReceivedHandshake {
		switch consume kind {
		case .classic(let identity, var initiation):
			let noise: Noise::ReceivedHandshake<Node>
			do {
				var bytes = initiation.noise.mutableSpan
				noise = try identity.authenticate(packet: &bytes, staticSecret: staticSecret)
			} catch {
				throw .noise(error)
			}
			let peer = noise.peerStaticKey
			// Decrypted in place: the timestamp follows the 32-byte ephemeral and 48-byte sealed static key.
			return ReceivedHandshake(
				senderID: initiation.senderID,
				kind: .classic(noise),
				timestamp: TAI64N(bytes: InlineArray { initiation.noise[80 + $0] }),
				peerStaticKey: peer,
				isRetry: false
			)
		case .hybrid(let identity, var initiation):
			let noise: Noise::HybridReceivedHandshake<Node>
			do {
				var bytes = initiation.noise.mutableSpan
				noise = try identity.authenticate(packet: &bytes, staticSecret: staticSecret)
			} catch {
				throw .noise(error)
			}
			let peer = noise.peerStaticKey
			let payloadStart = HybridHandshake.initiationOverhead - 16
			return ReceivedHandshake(
				senderID: initiation.senderID,
				kind: .hybrid(noise),
				timestamp: TAI64N(bytes: InlineArray { initiation.noise[payloadStart + $0] }),
				peerStaticKey: peer,
				isRetry: initiation.isRetry
			)
		}
	}
}

let wireGuardPrologue = Array("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
