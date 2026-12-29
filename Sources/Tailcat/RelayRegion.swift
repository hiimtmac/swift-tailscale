// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR

/// A DERP relay region that a Tailcat server listens through and its address
/// embeds: the subset of Go's `tailcfg.DERPRegion` that Tailcat addresses carry.
/// Values stay exactly as written (IP text, port integers) so addresses round
/// trip. An empty IP means DNS and `"none"` disables that family; a STUN port
/// of 0 means 3478 and -1 disables STUN; a DERP port of 0 means 443.
public struct RelayRegion: Sendable, Hashable {
	public var regionID: Int64
	public var regionCode: String
	public var regionName: String
	public var nodes: [RelayNode]

	public init(
		regionID: Int64 = 0,
		regionCode: String = "",
		regionName: String = "",
		nodes: [RelayNode] = []
	) {
		self.regionID = regionID
		self.regionCode = regionCode
		self.regionName = regionName
		self.nodes = nodes
	}
}

/// One DERP node of a ``RelayRegion``, mirroring Go Tailcat's `wireNode`.
public struct RelayNode: Sendable, Hashable {
	public var name: String
	public var regionID: Int64
	public var hostName: String
	/// The expected TLS certificate name when it differs from ``hostName``.
	public var certName: String
	public var ipv4: String
	public var ipv6: String
	public var stunPort: Int64
	public var derpPort: Int64
	public var insecureForTests: Bool
	/// STUN-only nodes cannot relay, so addresses never embed them.
	public var stunOnly: Bool

	public init(
		name: String = "",
		regionID: Int64 = 0,
		hostName: String = "",
		certName: String = "",
		ipv4: String = "",
		ipv6: String = "",
		stunPort: Int64 = 0,
		derpPort: Int64 = 0,
		insecureForTests: Bool = false,
		stunOnly: Bool = false
	) {
		self.name = name
		self.regionID = regionID
		self.hostName = hostName
		self.certName = certName
		self.ipv4 = ipv4
		self.ipv6 = ipv6
		self.stunPort = stunPort
		self.derpPort = derpPort
		self.insecureForTests = insecureForTests
		self.stunOnly = stunOnly
	}
}

// The short CBOR field names are the address wire format. Each is unique across
// the three wire structs (Go's TestWireFieldNames); never change or reuse one.
extension RelayRegion {
	static let wireFields = ["i", "c", "m", "N"]

	/// Go `ConnInfo.Addr`: drops STUN-only nodes and the fields `ParseAddr`
	/// restores (region ID, code and name, node region IDs, and node names next
	/// to a host name).
	func encodeAddressForm(to encoder: inout CBOREncoder) {
		let nodes = nodes.filter { !$0.stunOnly }
		encoder.map(count: nodes.isEmpty ? 0 : 1)
		guard !nodes.isEmpty else {
			return
		}
		encoder.text("N")
		encoder.array(count: nodes.count)
		for node in nodes {
			node.encodeAddressForm(to: &encoder)
		}
	}

	init(wire item: CBORItem) throws(AddressError) {
		self.init()
		try item.fields(Self.wireFields) { index, value throws(AddressError) in
			switch index {
			case 0:
				regionID = try value.integer() ?? 0
			case 1:
				regionCode = try value.text() ?? ""
			case 2:
				regionName = try value.text() ?? ""
			default:
				nodes =
					try value.array { node throws(AddressError) in try RelayNode(wire: node) }?
					.map { node throws(AddressError) in
						guard let node else {
							throw .nullNode
						}
						return node
					} ?? []
			}
		}
	}
}

extension RelayNode {
	static let wireFields = ["n", "i", "h", "t", "4", "6", "s", "d", "x"]

	func encodeAddressForm(to encoder: inout CBOREncoder) {
		let name = hostName.isEmpty ? name : ""
		let present = [
			!name.isEmpty, false, !hostName.isEmpty, !certName.isEmpty, !ipv4.isEmpty, !ipv6.isEmpty,
			stunPort != 0, derpPort != 0, insecureForTests,
		]
		encoder.map(count: present.count { $0 })
		for (text, value) in [("n", name), ("h", hostName), ("t", certName), ("4", ipv4), ("6", ipv6)]
		where !value.isEmpty {
			encoder.text(text)
			encoder.text(value)
		}
		for (text, value) in [("s", stunPort), ("d", derpPort)] where value != 0 {
			encoder.text(text)
			encoder.integer(value)
		}
		if insecureForTests {
			encoder.text("x")
			encoder.boolean(true)
		}
	}

	init(wire item: CBORItem) throws(AddressError) {
		self.init()
		try item.fields(Self.wireFields) { index, value throws(AddressError) in
			switch index {
			case 0:
				name = try value.text() ?? ""
			case 1:
				regionID = try value.integer() ?? 0
			case 2:
				hostName = try value.text() ?? ""
			case 3:
				certName = try value.text() ?? ""
			case 4:
				ipv4 = try value.text() ?? ""
			case 5:
				ipv6 = try value.text() ?? ""
			case 6:
				stunPort = try value.integer() ?? 0
			case 7:
				derpPort = try value.integer() ?? 0
			default:
				insecureForTests = try value.boolean() ?? false
			}
		}
	}
}
