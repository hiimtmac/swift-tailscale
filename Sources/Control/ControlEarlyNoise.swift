// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Keys
import NewCodable

struct ControlEarlyNoise: ControlValue {
	static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var challenge = false
			try object.decodeEachField { key throws(CodingError.Decoding) in
				challenge = key.matches(GoJSONField("nodekeychallenge"))
			} andValue: { value throws(CodingError.Decoding) in
				if challenge {
					_ = try ChallengePublicKey?.decode(from: &value, context: &context)
				} else {
					_ = try value.decode(JSONIgnoredValue.self)
				}
			}
		}
		return Self()
	}

	func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encodeDictionary { _ in }
	}

	static func validate(_ bytes: Span<UInt8>) throws(RegistrationError) {
		do {
			// Go unmarshals into *EarlyNoise and accepts JSON null.
			_ = try ControlJSON.decode(Self?.self, from: bytes)
		} catch {
			throw .invalidChallenge
		}
	}
}
