// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
public import NewCodable

/// Authenticated connection information. Go uses native signed integers and zero defaults.
package struct ServerInfoPayload: Equatable, Sendable, JSONDecodable {
	package var version: Int = 0
	package var tokenBucketBytesPerSecond: Int = 0
	package var tokenBucketBytesBurst: Int = 0

	package init() {}

	package static func decode(_ bytes: Span<UInt8>) throws(HandshakeError) -> Self {
		do {
			try GoJSONSyntax.validatePunctuation(bytes)
			return try NewJSONDecoder().decode(Self.self, from: bytes.bytes)
		} catch {
			throw .invalidJSON
		}
	}

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> Self {
		// Go leaves a scalar/struct's current value unchanged on null.
		if try decoder.decodeNil() { return Self() }
		return try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var info = Self()
			var field = 0
			try object.decodeEachField { key throws(CodingError.Decoding) in
				field =
					key.matches(GoJSONField("version"))
					? 1
					: key.matches(GoJSONField("tokenbucketbytespersecond"))
						? 2
						: key.matches(GoJSONField("tokenbucketbytesburst")) ? 3 : 0
			} andValue: { value throws(CodingError.Decoding) in
				guard field != 0 else {
					_ = try value.decode(JSONIgnoredValue.self)
					return
				}
				if try value.decodeNil() { return }
				let integer = try CheckedJSONInteger<Int>.decodeValue(from: &value)
				// Processing fields in source order preserves duplicate aliases and
				// earlier type errors even when a later duplicate is valid.
				switch field {
				case 1: info.version = integer
				case 2: info.tokenBucketBytesPerSecond = integer
				default: info.tokenBucketBytesBurst = integer
				}
			}
			return info
		}
	}
}
