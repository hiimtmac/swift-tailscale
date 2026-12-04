// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

package struct PeerID: Hashable, Sendable {
	package let rawValue: UInt32

	package init(_ rawValue: UInt32) {
		self.rawValue = rawValue
	}
}

package struct PeerConfig: Sendable {
	package let id: PeerID
	package let key: NodePublicKey
	package let psk: InlineArray<32, UInt8>
	/// tailscale/wireguard-go's experimental hybrid post-quantum handshake
	/// (`PeerConfig.Hybrid`). Both peers must agree: there is no fallback.
	/// Changing it for the same key keeps established sessions and applies to
	/// the next initiation, retry or response, as `Peer.SetHybridHandshake` does.
	package let hybrid: Bool
	/// A plaintext IP packet sent under each newly established session, before
	/// queued data: wireguard-go's `PeerPriorityMessageFunc`, which Tailscale
	/// uses for its TSMP disco key advertisement (DX6). It never starts a
	/// handshake; an empty or over-512-byte message is not sent.
	package let establishmentMessage: [UInt8]?

	package init(
		id: PeerID,
		key: NodePublicKey,
		psk: InlineArray<32, UInt8>,
		hybrid: Bool = false,
		establishmentMessage: [UInt8]? = nil
	) {
		self.id = id
		self.key = key
		self.psk = psk
		self.hybrid = hybrid
		self.establishmentMessage = establishmentMessage
	}

	/// wireguard-go's `MaxPriorityMessageContentSize`.
	static let maximumEstablishmentMessage = 512
}
