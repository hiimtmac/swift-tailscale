// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Keys
import Serialization
import SerializationJSON

struct ControlEarlyNoise: ControlValue {
	static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var challenge = false
			try object.deserializeEachField { key throws(DeserializationError) in
				challenge = key.matches(GoJSONField("nodekeychallenge"))
			} andValue: { (value: consuming _) throws(DeserializationError) in
				if challenge {
					_ = try ChallengePublicKey?.decode(from: value, context: &context)
				} else {
					_ = try value.deserialize(JSONIgnoredValue.self)
				}
			}
		}
		return Self()
	}

	func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serializeDictionary { _ in }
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
