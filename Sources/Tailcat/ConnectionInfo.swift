// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR
package import Keys

/// How to reach a Tailcat server: its WireGuard and path-discovery public keys,
/// the optional pre-shared key, and its DERP relay. Serialized as an
/// ``Address`` for out-of-band exchange.
package struct ConnectionInfo: Sendable {
	package var serverPublicKey: NodePublicKey
	/// The server's disco key, deliberately unlinkable to ``serverPublicKey``:
	/// disco frames show it in cleartext on direct paths, while the node key is
	/// the unguessable part of the address. All zeros means absent (old servers).
	package var serverDiscoPublicKey: DiscoPublicKey
	package var presharedKey: PresharedKey
	/// Whether the server uses the experimental hybrid post-quantum (ML-KEM-768)
	/// WireGuard handshake, which clients must then use too. The address then
	/// carries the 128-bit ``PresharedKey/forHybrid`` form of the key.
	package var hybrid: Bool
	/// Embedded relay regions. Either these or ``regionID`` must be set; Go
	/// servers embed exactly one region.
	package var regions: [RelayRegion]
	/// A region of the default DERP map, or -1 to pick one by latency at startup
	/// (saved identities only).
	package var regionID: Int64

	package init(
		serverPublicKey: NodePublicKey,
		serverDiscoPublicKey: DiscoPublicKey = .init(bytes: .init(repeating: 0)),
		presharedKey: PresharedKey = .zero,
		hybrid: Bool = false,
		regions: [RelayRegion] = [],
		regionID: Int64 = 0
	) {
		self.serverPublicKey = serverPublicKey
		self.serverDiscoPublicKey = serverDiscoPublicKey
		self.presharedKey = presharedKey
		self.hybrid = hybrid
		self.regions = regions
		self.regionID = regionID
	}

	static let wireFields = ["p", "k", "q", "y", "r", "i"]

	/// The compact address: `tc` and the base64url form of the CBOR wire struct.
	package var address: Address {
		let hasDisco = serverDiscoPublicKey.bytes.indices.contains { serverDiscoPublicKey.bytes[$0] != 0 }
		var encoder = CBOREncoder()
		encoder.map(
			count: 1 + (hasDisco ? 1 : 0) + (presharedKey.isZero ? 0 : 1) + (hybrid ? 1 : 0)
				+ (regions.isEmpty ? 0 : 1) + (regionID == 0 ? 0 : 1)
		)
		encoder.text("p")
		encoder.bytes(serverPublicKey.bytes)
		if hasDisco {
			encoder.text("k")
			encoder.bytes(serverDiscoPublicKey.bytes)
		}
		if !presharedKey.isZero {
			encoder.text("q")
			encoder.bytes(presharedKey.bytes.span.extracting(..<(hybrid ? PresharedKey.hybridCount : 32)))
		}
		if hybrid {
			encoder.text("y")
			encoder.boolean(true)
		}
		if !regions.isEmpty {
			encoder.text("r")
			encoder.array(count: regions.count)
			for region in regions {
				region.encodeAddressForm(to: &encoder)
			}
		}
		if regionID != 0 {
			encoder.text("i")
			encoder.integer(regionID)
		}
		return Address(text: Address.prefix + Base64URL.encode(encoder.bytes))
	}

	/// Go `ParseAddr`: decodes the wire struct, rejects null regions and nodes,
	/// then restores the fields encoding elides.
	package init(parsing address: Address) throws(AddressError) {
		guard address.text.utf8.starts(with: Address.prefix.utf8) else {
			throw .missingPrefix
		}
		guard let bytes = Base64URL.decode(address.text.dropFirst(Address.prefix.count).utf8) else {
			throw .invalidBase64
		}
		let item: CBORItem
		do {
			item = try CBORItem(decoding: bytes.span)
		} catch {
			throw .invalidCBOR(error)
		}
		var server = InlineArray<32, UInt8>(repeating: 0)
		var disco = server
		var presharedKeyBytes: [UInt8]?
		var hybrid = false
		var regions: [RelayRegion?] = []
		var regionID: Int64 = 0
		try item.fields(Self.wireFields) { index, value throws(AddressError) in
			switch index {
			case 0:
				server = try value.key() ?? server
			case 1:
				disco = try value.key() ?? disco
			case 2:
				presharedKeyBytes = try value.byteString()
			case 3:
				hybrid = try value.boolean() ?? false
			case 4:
				regions = try value.array { region throws(AddressError) in try RelayRegion(wire: region) } ?? []
			default:
				regionID = try value.integer() ?? 0
			}
		}
		// Go rejects a key of the other handshake type's length, so clients from
		// before the hybrid handshake fail to parse a hybrid address.
		var presharedKey = PresharedKey.zero
		if let presharedKeyBytes {
			guard presharedKeyBytes.count == (hybrid ? PresharedKey.hybridCount : 32) else {
				throw .invalidPresharedKeyLength(presharedKeyBytes.count)
			}
			presharedKey = PresharedKey(bytes: InlineArray { $0 < presharedKeyBytes.count ? presharedKeyBytes[$0] : 0 })
		}
		var restored: [RelayRegion] = []
		for (index, region) in regions.enumerated() {
			guard var region else {
				throw .nullRegion
			}
			if region.regionID == 0 {
				region.regionID = Int64(index + 1)
			}
			if region.regionCode.isEmpty {
				region.regionCode = String(region.regionID)
			}
			for node in region.nodes.indices {
				if region.nodes[node].name.isEmpty {
					// Netcheck identifies nodes by name, so each needs a unique one.
					region.nodes[node].name = region.nodes[node].hostName
				}
				if region.nodes[node].regionID == 0 {
					region.nodes[node].regionID = region.regionID
				}
			}
			restored.append(region)
		}
		self.init(
			serverPublicKey: NodePublicKey(bytes: server),
			serverDiscoPublicKey: DiscoPublicKey(bytes: disco),
			presharedKey: presharedKey,
			hybrid: hybrid,
			regions: restored,
			regionID: regionID
		)
	}
}
