// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Serialization
package import SerializationJSON

/// Consume unknown fields through the normal parser, retaining syntax checks
/// without a JSON value tree. Upstream's automatic skip path doesn't validate
/// the full number grammar, so explicitly visit arbitrary-precision tokens.
package struct JSONIgnoredValue: JSONDeserializable {
	package static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Self {
		try decoder.deserializeAny(IgnoredValueVisitor())
		return Self()
	}
}

private struct IgnoredValueVisitor: JSONDeserializationVisitor {
	typealias DeserializedValue = Void
	var prefersArbitraryPrecisionNumbers: Bool { true }

	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(DeserializationError) {
		try JSONNumberSyntax.validate(text)
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(DeserializationError) {
		try JSONNumberSyntax.validate(ContiguousUTF8(text).utf8Span)
	}

	func visit(_ value: Bool) throws(DeserializationError) {}

	func visitUTF8Bytes(_ text: UTF8Span) throws(DeserializationError) {}

	func visitNone() throws(DeserializationError) {}

	// Nested values visit this visitor directly rather than through
	// JSONIgnoredValue's conformance: each level is recursive, and the shorter
	// chain halves its frames, keeping a document at the nesting limit within an
	// Apple secondary thread's stack in debug builds (see GoJSONSyntax).
	func visit(
		deserializer: inout some JSONDictionaryDeserializer & ~Copyable & ~Escapable
	) throws(DeserializationError) {
		while let _ = try deserializer.nextField() {
			try deserializer.nextValue().deserializeAny(self)
		}
	}

	func visit(deserializer: inout some JSONArrayDeserializer & ~Copyable & ~Escapable) throws(DeserializationError) {
		while let element = try deserializer.nextElement() {
			try element.deserializeAny(self)
		}
	}
}
