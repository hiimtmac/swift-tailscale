// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The JSON form of Go Tailcat e00cdde's tailcat.PrivateKey, which the Go CLI
// saves as <name>.private.json (genkey) and loads with --key.

import JSONSupport
import Keys
import Serialization
import SerializationJSON

extension Identity {
	/// Reads Go's `json.Unmarshal` form of a `tailcat.PrivateKey`: the node
	/// private key and the connection information (pre-shared key and relay).
	/// Field names match case-insensitively, unknown fields are ignored and null
	/// leaves a field unset, as in Go. Stored public keys are derived again from
	/// the private key. Unlike Go, which treats a missing or zero private key as
	/// "generate one", this rejects it: a damaged identity file must not silently
	/// become a new identity.
	public init(json bytes: [UInt8]) throws(TailcatError) {
		let file: IdentityFile
		do {
			try GoJSONSyntax.validatePunctuation(bytes.span)
			file = try JSONDeserializer().deserialize(IdentityFile.self, from: bytes.span.bytes)
		} catch {
			throw .invalidIdentity
		}
		guard let privateText = file.privateKey else { throw .invalidIdentity }
		let key: NodeKeyPair
		do {
			key = try NodeKeyPair(text: privateText)
		} catch {
			throw .invalidIdentity
		}
		let raw = key.copyBytes()
		guard raw.indices.contains(where: { raw[$0] != 0 }) else {
			throw .invalidIdentity
		}
		var presharedKey = PresharedKey.zero
		if let text = file.connection.presharedKey {
			guard let parsed = PresharedKey(text: text) else { throw .invalidIdentity }
			presharedKey = parsed
		}
		var regions: [RelayRegion] = []
		for region in file.connection.regions {
			// Go keeps a null element as a nil pointer and later dereferences it.
			guard let region else { throw .invalidIdentity }
			regions.append(region)
		}
		self.init(key: key, presharedKey: presharedKey, regions: regions, regionID: file.connection.regionID)
	}

	/// Go's `json.Marshal` form, readable by the Go CLI's `--key`. It contains
	/// the private key and pre-shared key: store it owner-only.
	public borrowing func json() -> [UInt8] {
		var output = GoJSONWriter()
		output.raw("{\"Private\":")
		// The explicit private-key export boundary, in Go's `privkey:` text.
		let digits = Array("0123456789abcdef".utf8)
		let privateText = key.withBytes { bytes in
			String(
				decoding: bytes.indices.flatMap { [digits[Int(bytes[$0] >> 4)], digits[Int(bytes[$0] & 0xf)]] },
				as: UTF8.self
			)
		}
		output.string("privkey:" + privateText)
		output.raw(",\"Public\":{\"ServerPublic\":")
		output.string(key.publicKey.description)
		output.raw(",\"ServerDiscoPublic\":")
		output.string(key.privateKey.tailcatDiscoKey().publicKey.description)
		output.raw(",\"PresharedKey\":")
		output.string(presharedKey.text)
		if !regions.isEmpty {
			output.raw(",\"Region\":[")
			for (index, region) in regions.enumerated() {
				if index > 0 { output.raw(",") }
				region.writeGoJSON(to: &output)
			}
			output.raw("]")
		}
		if regionID != 0 {
			output.raw(",\"RegionID\":\(regionID)")
		}
		output.raw("}}")
		return output.bytes
	}
}

/// Compact JSON with Go's `encoding/json` string escaping.
struct GoJSONWriter {
	private(set) var bytes: [UInt8] = []

	mutating func raw(_ text: String) {
		bytes += text.utf8
	}

	mutating func string(_ text: String) {
		let hex = Array("0123456789abcdef".utf8)
		bytes.append(UInt8(ascii: "\""))
		for scalar in text.unicodeScalars {
			switch scalar {
			case "\"":
				raw("\\\"")
			case "\\":
				raw("\\\\")
			case "\n":
				raw("\\n")
			case "\r":
				raw("\\r")
			case "\t":
				raw("\\t")
			case "<", ">", "&", "\u{2028}", "\u{2029}":
				// Go escapes these for safe embedding in HTML and JavaScript.
				let value = scalar.value
				raw("\\u")
				bytes += [12, 8, 4, 0].map { hex[Int(value >> $0 & 0xf)] }
			case _ where scalar.value < 0x20:
				raw("\\u00")
				bytes += [hex[Int(scalar.value >> 4)], hex[Int(scalar.value & 0xf)]]
			default:
				bytes += String(scalar).utf8
			}
		}
		bytes.append(UInt8(ascii: "\""))
	}

	mutating func field(_ name: String, _ value: String, first: Bool = false) {
		raw(first ? "\"\(name)\":" : ",\"\(name)\":")
		string(value)
	}
}

extension RelayRegion {
	/// Go's `json.Marshal` of a `tailcfg.DERPRegion` with these fields.
	func writeGoJSON(to output: inout GoJSONWriter) {
		output.raw("{\"RegionID\":\(regionID)")
		output.field("RegionCode", regionCode)
		output.field("RegionName", regionName)
		if nodes.isEmpty {
			// A nil slice, as Go marshals a region built without nodes.
			output.raw(",\"Nodes\":null}")
			return
		}
		output.raw(",\"Nodes\":[")
		for (index, node) in nodes.enumerated() {
			if index > 0 { output.raw(",") }
			output.raw("{")
			output.field("Name", node.name, first: true)
			output.raw(",\"RegionID\":\(node.regionID)")
			output.field("HostName", node.hostName)
			for (name, value) in [("CertName", node.certName), ("IPv4", node.ipv4), ("IPv6", node.ipv6)]
			where !value.isEmpty {
				output.field(name, value)
			}
			if node.stunPort != 0 { output.raw(",\"STUNPort\":\(node.stunPort)") }
			if node.stunOnly { output.raw(",\"STUNOnly\":true") }
			if node.derpPort != 0 { output.raw(",\"DERPPort\":\(node.derpPort)") }
			if node.insecureForTests { output.raw(",\"InsecureForTests\":true") }
			output.raw("}")
		}
		output.raw("]}")
	}
}

// Decoding follows Go's encoding/json: GoJSONField folds case as Go does,
// later duplicates overwrite earlier ones, null leaves a field unchanged and
// unknown fields are syntax-checked and ignored.

/// The index of the first name matching `key`, if any.
private func fieldIndex(
	_ key: borrowing some JSONFieldDeserializer & ~Escapable,
	_ names: [String]
) -> Int? {
	for (index, name) in names.enumerated() where key.matches(GoJSONField(name)) {
		return index
	}
	return nil
}

private struct IdentityFile: JSONDeserializable {
	var privateKey: String?
	var connection = ConnectionFile()

	static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Self {
		var file = Self()
		if try decoder.deserializeNil() { return file }
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var field: Int?
			try object.deserializeEachField { key throws(DeserializationError) in
				field = fieldIndex(key, ["private", "public"])
			} andValue: { (value: consuming _) throws(DeserializationError) in
				switch field {
				case 0:
					if try !value.deserializeNil() { file.privateKey = try value.deserialize(String.self) }
				case 1:
					try file.connection.merge(from: value)
				default:
					_ = try value.deserialize(JSONIgnoredValue.self)
				}
			}
		}
		return file
	}
}

private struct ConnectionFile {
	var presharedKey: String?
	var regions: [RelayRegion?] = []
	var regionID: Int64 = 0

	mutating func merge<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) {
		if try decoder.deserializeNil() { return }
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var field: Int?
			try object.deserializeEachField { key throws(DeserializationError) in
				field = fieldIndex(key, ["serverpublic", "serverdiscopublic", "presharedkey", "region", "regionid"])
			} andValue: { (value: consuming _) throws(DeserializationError) in
				switch field {
				case 0, 1:
					// Derived from the private key; still checked as key text, as Go does.
					if try !value.deserializeNil() {
						let text = try value.deserialize(String.self)
						let valid =
							field == 0
							? (try? NodePublicKey(text: text)) != nil : (try? DiscoPublicKey(text: text)) != nil
						guard valid else { throw DeserializationError(.dataCorrupted) }
					}
				case 2:
					if try !value.deserializeNil() { presharedKey = try value.deserialize(String.self) }
				case 3:
					regions = try value.deserializeNil() ? [] : RelayRegion.decodeGoJSONArray(from: value)
				case 4:
					if try !value.deserializeNil() { regionID = try CheckedJSONInteger<Int64>.decodeValue(from: value) }
				default:
					_ = try value.deserialize(JSONIgnoredValue.self)
				}
			}
		}
	}
}

extension RelayRegion {
	fileprivate static func decodeGoJSONArray<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> [RelayRegion?] {
		try decoder.deserializeArray { array throws(DeserializationError) in
			var regions: [RelayRegion?] = []
			try array.deserializeEachElement { (value: consuming _) throws(DeserializationError) in
				if try value.deserializeNil() {
					regions.append(nil)
				} else {
					try regions.append(RelayRegion.decodeGoJSON(from: value))
				}
			}
			return regions
		}
	}

	/// `skippingNullNodes`: Go `ConnInfo.Expand` drops null nodes from an
	/// untrusted DERP map (Go f57ba09); elsewhere a null node is rejected.
	static func decodeGoJSON<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		skippingNullNodes: Bool = false
	) throws(DeserializationError) -> RelayRegion {
		var region = RelayRegion()
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var field: Int?
			try object.deserializeEachField { key throws(DeserializationError) in
				field = fieldIndex(key, ["regionid", "regioncode", "regionname", "nodes"])
			} andValue: { (value: consuming _) throws(DeserializationError) in
				guard let field else {
					_ = try value.deserialize(JSONIgnoredValue.self)
					return
				}
				if try value.deserializeNil() { return }
				switch field {
				case 0:
					region.regionID = try CheckedJSONInteger<Int64>.decodeValue(from: value)
				case 1:
					region.regionCode = try value.deserialize(String.self)
				case 2:
					region.regionName = try value.deserialize(String.self)
				default:
					region.nodes = try value.deserializeArray { array throws(DeserializationError) in
						var nodes: [RelayNode] = []
						try array.deserializeEachElement { (node: consuming _) throws(DeserializationError) in
							// A null node would be a nil pointer Go dereferences later.
							if try node.deserializeNil() {
								if skippingNullNodes { return }
								throw DeserializationError(.dataCorrupted)
							}
							try nodes.append(RelayNode.decodeGoJSON(from: node))
						}
						return nodes
					}
				}
			}
		}
		return region
	}
}

extension RelayNode {
	fileprivate static func decodeGoJSON<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> RelayNode {
		var node = RelayNode()
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var field: Int?
			try object.deserializeEachField { key throws(DeserializationError) in
				field = fieldIndex(
					key,
					[
						"name", "regionid", "hostname", "certname", "ipv4", "ipv6", "stunport", "derpport", "stunonly",
						"insecurefortests",
					]
				)
			} andValue: { (value: consuming _) throws(DeserializationError) in
				guard let field else {
					_ = try value.deserialize(JSONIgnoredValue.self)
					return
				}
				if try value.deserializeNil() { return }
				switch field {
				case 0: node.name = try value.deserialize(String.self)
				case 1: node.regionID = try CheckedJSONInteger<Int64>.decodeValue(from: value)
				case 2: node.hostName = try value.deserialize(String.self)
				case 3: node.certName = try value.deserialize(String.self)
				case 4: node.ipv4 = try value.deserialize(String.self)
				case 5: node.ipv6 = try value.deserialize(String.self)
				case 6: node.stunPort = try CheckedJSONInteger<Int64>.decodeValue(from: value)
				case 7: node.derpPort = try CheckedJSONInteger<Int64>.decodeValue(from: value)
				case 8: node.stunOnly = try value.deserialize(Bool.self)
				default: node.insecureForTests = try value.deserialize(Bool.self)
				}
			}
		}
		return node
	}
}
