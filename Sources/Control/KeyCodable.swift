// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
package import Serialization
package import SerializationJSON

// The wire conformance stays in Control; Keys keeps its existing dependencies.
extension PublicKey: ControlScalar {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		if try decoder.deserializeNil() { return Self(bytes: InlineArray(repeating: 0)) }
		return try decoder.deserializeString(ControlPublicKeyVisitor<Purpose>())
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(description)
	}
}

private struct ControlPublicKeyVisitor<Purpose: KeyPurpose>: DeserializationStringVisitor {
	typealias DeserializedValue = PublicKey<Purpose>

	/// An empty string is rejected, as Go's `parseHex` and Rust's key parser do.
	func visitUTF8Bytes(_ text: UTF8Span) throws(DeserializationError) -> DeserializedValue {
		do { return try PublicKey(text: text) } catch {
			throw .dataCorrupted()
		}
	}
}
