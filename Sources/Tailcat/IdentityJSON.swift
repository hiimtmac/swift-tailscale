// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The JSON form of Go Tailcat e00cdde's tailcat.PrivateKey, which the Go CLI
// saves as <name>.private.json (genkey) and loads with --key.

import JSONSupport
import Keys
import NewCodable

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
			file = try NewJSONDecoder().decode(IdentityFile.self, from: bytes.span.bytes)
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
	_ key: borrowing some JSONFieldDecoder & ~Escapable,
	_ names: [String]
) -> Int? {
	for (index, name) in names.enumerated() where key.matches(GoJSONField(name)) {
		return index
	}
	return nil
}

private struct IdentityFile: JSONDecodable {
	var privateKey: String?
	var connection = ConnectionFile()

	static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> Self {
		var file = Self()
		if try decoder.decodeNil() { return file }
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var field: Int?
			try object.decodeEachField { key throws(CodingError.Decoding) in
				field = fieldIndex(key, ["private", "public"])
			} andValue: { value throws(CodingError.Decoding) in
				switch field {
				case 0:
					if try !value.decodeNil() { file.privateKey = try value.decode(String.self) }
				case 1:
					try file.connection.merge(from: &value)
				default:
					_ = try value.decode(JSONIgnoredValue.self)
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

	mutating func merge<D: JSONDecoderProtocol & ~Escapable>(from decoder: inout D) throws(CodingError.Decoding) {
		if try decoder.decodeNil() { return }
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var field: Int?
			try object.decodeEachField { key throws(CodingError.Decoding) in
				field = fieldIndex(key, ["serverpublic", "serverdiscopublic", "presharedkey", "region", "regionid"])
			} andValue: { value throws(CodingError.Decoding) in
				switch field {
				case 0, 1:
					// Derived from the private key; still checked as key text, as Go does.
					if try !value.decodeNil() {
						let text = try value.decode(String.self)
						let valid =
							field == 0
							? (try? NodePublicKey(text: text)) != nil : (try? DiscoPublicKey(text: text)) != nil
						guard valid else { throw CodingError.Decoding(kind: .dataCorrupted) }
					}
				case 2:
					if try !value.decodeNil() { presharedKey = try value.decode(String.self) }
				case 3:
					regions = try value.decodeNil() ? [] : RelayRegion.decodeGoJSONArray(from: &value)
				case 4:
					if try !value.decodeNil() { regionID = try CheckedJSONInteger<Int64>.decodeValue(from: &value) }
				default:
					_ = try value.decode(JSONIgnoredValue.self)
				}
			}
		}
	}
}

extension RelayRegion {
	fileprivate static func decodeGoJSONArray<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> [RelayRegion?] {
		try decoder.decodeArray { array throws(CodingError.Decoding) in
			var regions: [RelayRegion?] = []
			try array.decodeEachElement { value throws(CodingError.Decoding) in
				if try value.decodeNil() {
					regions.append(nil)
				} else {
					try regions.append(RelayRegion.decodeGoJSON(from: &value))
				}
			}
			return regions
		}
	}

	/// `skippingNullNodes`: Go `ConnInfo.Expand` drops null nodes from an
	/// untrusted DERP map (Go f57ba09); elsewhere a null node is rejected.
	static func decodeGoJSON<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		skippingNullNodes: Bool = false
	) throws(CodingError.Decoding) -> RelayRegion {
		var region = RelayRegion()
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var field: Int?
			try object.decodeEachField { key throws(CodingError.Decoding) in
				field = fieldIndex(key, ["regionid", "regioncode", "regionname", "nodes"])
			} andValue: { value throws(CodingError.Decoding) in
				guard let field else {
					_ = try value.decode(JSONIgnoredValue.self)
					return
				}
				if try value.decodeNil() { return }
				switch field {
				case 0:
					region.regionID = try CheckedJSONInteger<Int64>.decodeValue(from: &value)
				case 1:
					region.regionCode = try value.decode(String.self)
				case 2:
					region.regionName = try value.decode(String.self)
				default:
					region.nodes = try value.decodeArray { array throws(CodingError.Decoding) in
						var nodes: [RelayNode] = []
						try array.decodeEachElement { node throws(CodingError.Decoding) in
							// A null node would be a nil pointer Go dereferences later.
							if try node.decodeNil() {
								if skippingNullNodes { return }
								throw CodingError.Decoding(kind: .dataCorrupted)
							}
							try nodes.append(RelayNode.decodeGoJSON(from: &node))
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
	fileprivate static func decodeGoJSON<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> RelayNode {
		var node = RelayNode()
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var field: Int?
			try object.decodeEachField { key throws(CodingError.Decoding) in
				field = fieldIndex(
					key,
					[
						"name", "regionid", "hostname", "certname", "ipv4", "ipv6", "stunport", "derpport", "stunonly",
						"insecurefortests",
					]
				)
			} andValue: { value throws(CodingError.Decoding) in
				guard let field else {
					_ = try value.decode(JSONIgnoredValue.self)
					return
				}
				if try value.decodeNil() { return }
				switch field {
				case 0: node.name = try value.decode(String.self)
				case 1: node.regionID = try CheckedJSONInteger<Int64>.decodeValue(from: &value)
				case 2: node.hostName = try value.decode(String.self)
				case 3: node.certName = try value.decode(String.self)
				case 4: node.ipv4 = try value.decode(String.self)
				case 5: node.ipv6 = try value.decode(String.self)
				case 6: node.stunPort = try CheckedJSONInteger<Int64>.decodeValue(from: &value)
				case 7: node.derpPort = try CheckedJSONInteger<Int64>.decodeValue(from: &value)
				case 8: node.stunOnly = try value.decode(Bool.self)
				default: node.insecureForTests = try value.decode(Bool.self)
				}
			}
		}
		return node
	}
}
