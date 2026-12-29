// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Serialization

/// Match an object key exactly, byte for byte, for case-sensitive formats
/// such as the key file; Go-compatible Control keys use ``GoJSONField``.
/// `matches(_:)` is DeserializationField's exact comparison of ``withUTF8Span(_:)``.
package struct JSONFieldName: DeserializationField {
	let name: String

	package init(_ name: String) {
		self.name = name
	}

	package static func field(for key: UTF8Span) throws(DeserializationError) -> Self {
		Self(String(copying: key))
	}

	package func withUTF8Span<T: ~Copyable, E>(_ body: (UTF8Span) throws(E) -> T) throws(E) -> T {
		try body(ContiguousUTF8(name).utf8Span)
	}
}
