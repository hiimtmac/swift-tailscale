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
	/// derived once per endpoint rather than once per initiation.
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
			let noise: Noise::ReceivedHandshake<Node>
			do {
				var bytes = initiation.noise.mutableSpan
				noise = try Noise::ReceivedHandshake(
					pattern: .ikpsk2,
					packet: &bytes,
					payloadCount: 12,
					prologue: prologue.span,
					staticKey: staticKey
				)
			} catch {
				throw .noise(error)
			}
			// Decrypted in place: the timestamp follows the 32-byte ephemeral and 48-byte sealed static key.
			timestamp = TAI64N(bytes: InlineArray { initiation.noise[80 + $0] })
			senderID = initiation.senderID
			peerStaticKey = noise.peerStaticKey
			isRetry = false
			kind = .classic(noise)
		case .hybridHandshakeInitiation(var initiation):
			guard (macs ?? MACReceiver(localKey: staticKey.publicKey)).verifyMACs(packet) else { throw .invalidMAC }
			let noise: Noise::HybridReceivedHandshake<Node>
			do {
				var bytes = initiation.noise.mutableSpan
				noise = try Noise::HybridReceivedHandshake(
					packet: &bytes,
					payloadCount: 12,
					prologue: prologue.span,
					staticKey: staticKey
				)
			} catch {
				throw .noise(error)
			}
			let payloadStart = HybridHandshake.initiationOverhead - 16
			timestamp = TAI64N(bytes: InlineArray { initiation.noise[payloadStart + $0] })
			senderID = initiation.senderID
			peerStaticKey = noise.peerStaticKey
			isRetry = initiation.isRetry
			kind = .hybrid(noise)
		default:
			throw .invalidMessage
		}
	}
}

let wireGuardPrologue = Array("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
