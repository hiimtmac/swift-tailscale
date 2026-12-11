// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
import JSONSupport
import Serialization
import SerializationJSON

struct CertificateDNSResponse: ControlValue {
	static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		if try decoder.deserializeNil() { return Self() }
		try decoder.deserializeStruct { object throws(DeserializationError) in
			try object.deserializeEachField { _ in
			} andValue: { (value: consuming _) throws(DeserializationError) in
				_ = try value.deserialize(JSONIgnoredValue.self)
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
}
