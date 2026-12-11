// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

/// A Tailcat node identity: its WireGuard private key and, for servers, the
/// pre-shared key and relay choice that its address carries. Go calls this a
/// `PrivateKey`; despite Go's historical field name `Public`, the connection
/// information contains the pre-shared key, so the whole identity is secret.
///
/// `~Copyable` and `Sendable`, like `NodeIdentity`: one owner at a time.
public struct Identity: ~Copyable, Sendable {
	package let key: NodeKeyPair
	package var presharedKey: PresharedKey
	/// Saved server identities may fix their relay: embedded regions, or a
	/// default DERP map region ID (-1 picks one by latency at startup).
	package var regions: [RelayRegion]
	package var regionID: Int64

	/// A new random identity with a random pre-shared key. Its relay is chosen
	/// by latency at startup; saved, it records `RegionID` −1 as Go's
	/// `genkey` does, which Go's `serve --key` requires.
	public init() {
		self.init(key: NodeKeyPair(), presharedKey: .random(), regionID: -1)
	}

	/// A new random identity, as Go's `tailcat genkey` makes it.
	///
	/// - Parameters:
	///   - relay: The relay a server identity records: ``RelaySelection/automatic``
	///     (`RegionID` −1, chosen by latency at each start), a region ID, or a
	///     custom region embedded in the address. Nil makes a client identity,
	///     which records no relay (`genkey --client`).
	///   - presharedKey: Whether the identity carries a random WireGuard
	///     pre-shared key. Its address then includes the key, which is
	///     recommended; false (`genkey --psk=false`) gives shorter addresses that
	///     Tailcat clients v0.5.0 and earlier accept, and weakens security.
	public init(relay: RelaySelection?, presharedKey: Bool = true) {
		let regions: [RelayRegion]
		let regionID: Int64
		switch relay {
		case nil: (regions, regionID) = ([], 0)
		case .automatic: (regions, regionID) = ([], -1)
		case .region(let id): (regions, regionID) = ([], id)
		case .custom(let region): (regions, regionID) = ([region], 0)
		}
		self.init(
			key: NodeKeyPair(),
			presharedKey: presharedKey ? .random() : .zero,
			regions: regions,
			regionID: regionID
		)
	}

	/// Whether the identity holds a WireGuard pre-shared key. Go key files from
	/// `genkey --psk=false` or older versions have none.
	public var hasPresharedKey: Bool { presharedKey != .zero }

	package init(
		key: consuming NodeKeyPair,
		presharedKey: PresharedKey,
		regions: [RelayRegion] = [],
		regionID: Int64 = 0
	) {
		self.key = key
		self.presharedKey = presharedKey
		self.regions = regions
		self.regionID = regionID
	}

	/// The node public key (`nodekey:` text) servers use to authorize clients.
	public var publicKey: String { key.publicKey.description }

	/// The derived path-discovery public key (`discokey:` text).
	public var discoPublicKey: String { key.privateKey.tailcatDiscoKey().publicKey.description }

	/// The tailcat address of the identity's saved connection information, as
	/// Go's `genkey` prints it (`ConnInfo.Addr`). An identity whose relay is
	/// ``RelaySelection/automatic`` records region −1, so its address names no
	/// relay a client can reach yet; a running ``Server`` publishes its address
	/// with the region it chose embedded.
	public var address: String {
		ConnectionInfo(
			serverPublicKey: key.publicKey,
			serverDiscoPublicKey: key.privateKey.tailcatDiscoKey().publicKey,
			presharedKey: presharedKey,
			regions: regions,
			regionID: regionID
		).address.text
	}
}

extension Identity {
	/// The relay a saved server identity records, as Go's `genkey` writes it:
	/// embedded regions (`--region=<host>`, `--embed-derp-map`), a fixed region
	/// ID, or -1 to pick by latency at each start. Nil when it records none.
	public var relay: RelaySelection? {
		if let region = regions.first { return .custom(region) }
		switch regionID {
		case 0: return nil
		case -1: return .automatic
		default: return .region(id: regionID)
		}
	}
}
