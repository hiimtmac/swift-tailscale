// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import JSONSupport
package import Serialization
package import SerializationJSON

/// Exact uninterpreted JSON, including whitespace, duplicate keys and huge numbers.
/// Storage is shared with its pending decoder request until the boundary resolves it.
package struct RawJSON: ControlValue, Sendable, Equatable {
	private let fragment: ControlJSONFragment
	package var text: String { fragment.text }

	private init(fragment: ControlJSONFragment) {
		self.fragment = fragment
	}

	package init(_ text: String) throws(ControlJSONError) {
		self = try ControlJSON.decode(Self.self, from: ContiguousUTF8(text).utf8Span.span)
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		_ = try decoder.deserialize(JSONIgnoredValue.self)
		let fragment = ControlJSONFragment()
		context.requests.append(.init(path: context.path.snapshot(), fragment: fragment))
		return Self(fragment: fragment)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		context.requests.append(.init(path: context.path.snapshot(), text: text))
		try encoder.serializeNil()
	}

	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.text == rhs.text
	}
}
