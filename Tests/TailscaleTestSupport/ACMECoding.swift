// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import JSONSupport
import Serialization
import SerializationJSON
import PlatformFoundation
import TailscaleHTTPS

enum ACMECoding {
	static func encode(_ value: some JSONSerializable) throws(ManagedHTTPSError) -> [UInt8] {
		do {
			let encoded: GrowableSerializationBytes = try JSONSerializer().serialize(value)
			let span = encoded.span
			return Array(capacity: span.count) { output in
				for index in span.indices { output.append(span[index]) }
			}
		} catch {
			throw .invalidResponse
		}
	}

	static func decode<Value: JSONDeserializable>(
		_ type: Value.Type,
		from bytes: [UInt8]
	) throws(ManagedHTTPSError) -> Value {
		do {
			try GoJSONSyntax.validatePunctuation(bytes.span)
			return try JSONDeserializer().deserialize(type, from: bytes.span.bytes)
		} catch {
			throw .invalidResponse
		}
	}

	static func base64(_ bytes: some Sequence<UInt8>) -> String {
		String(
			decoding: Data(bytes).base64EncodedString().utf8.compactMap {
				// Base64url without padding (RFC 7515 §2): drop "=" (61), "+" (43) to "-", "/" (47) to "_".
				$0 == 61 ? nil : $0 == 43 ? UInt8(45) : $0 == 47 ? UInt8(95) : $0
			},
			as: UTF8.self
		)
	}

	static func jwk(_ key: P256.Signing.PrivateKey) -> ACMEWire.JWK {
		let bytes = key.publicKey.x963Representation
		// X9.63 uncompressed point: 0x04, then 32-byte X and 32-byte Y.
		return .init(crv: "P-256", kty: "EC", x: base64(bytes[1..<33]), y: base64(bytes[33..<65]))
	}

	static func thumbprint(_ key: P256.Signing.PrivateKey) -> String {
		let jwk = jwk(key)
		// RFC 7638 requires these exact lexicographically ordered JWK members.
		let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(jwk.x)\",\"y\":\"\(jwk.y)\"}"
		return base64(SHA256.hash(data: Array(canonical.utf8)))
	}
}
