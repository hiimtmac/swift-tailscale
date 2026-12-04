// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import NewCodable

/// Exact uninterpreted JSON, including whitespace, duplicate keys and huge numbers.
/// Storage is shared with its pending decoder request until the boundary resolves it.
package struct RawJSON: ControlValue, Sendable, Equatable {
	private let fragment: ControlJSONFragment
	package var text: String { fragment.text }

	private init(fragment: ControlJSONFragment) {
		self.fragment = fragment
	}

	package init(_ text: String) throws(ControlJSONError) {
		self = try ControlJSON.decode(Self.self, from: text.utf8Span.span)
	}

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		_ = try decoder.decode(JSONIgnoredValue.self)
		let fragment = ControlJSONFragment()
		context.requests.append(.init(path: context.path.snapshot(), fragment: fragment))
		return Self(fragment: fragment)
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		context.requests.append(.init(path: context.path.snapshot(), text: text))
		try encoder.encodeNil()
	}

	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.text == rhs.text
	}
}
