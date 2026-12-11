// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
package import Serialization
package import SerializationJSON

/// Go's hwattestpub: prefix plus an uncompressed, validated P-256 public point.
/// A wire model only; this does not implement hardware attestation.
package struct HardwareAttestationPublicKey: ControlScalar, Sendable {
	package let text: String

	package init(_ text: String) throws(ControlJSONError) {
		if text.isEmpty {
			self.text = text
			return
		}
		guard text.hasPrefix("hwattestpub:") else { throw .invalidJSON }
		let hex = Array(text.dropFirst(12).utf8)
		guard hex.count == 130,  // 65-byte uncompressed point: 0x04 || X || Y.
			hex.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }
			)
		else { throw .invalidJSON }
		var bytes: [UInt8] = []
		for i in stride(from: 0, to: hex.count, by: 2) {
			guard let byte = UInt8(String(decoding: hex[i...i + 1], as: UTF8.self), radix: 16) else {
				throw .invalidJSON
			}
			bytes.append(byte)
		}
		do { _ = try P256.Signing.PublicKey(x963Representation: bytes) } catch {
			throw .invalidJSON
		}
		self.text = text.lowercased()
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		do { return try Self(decoder.deserialize(String.self)) } catch {
			throw .dataCorrupted()
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(text)
	}
}
