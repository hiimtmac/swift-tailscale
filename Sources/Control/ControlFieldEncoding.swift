// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Serialization
package import SerializationJSON

extension JSONDictionarySerializer where Self: ~Copyable & ~Escapable {
	package mutating func field<T: ControlValue>(
		_ name: String,
		_ value: T,
		ordinal: inout Int,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try context.path.pushEncoding(ordinal)
		defer { context.path.pop() }
		ordinal += 1
		try serialize(key: ContiguousUTF8(name).utf8Span, checkForEscapes: true) { encoder throws(SerializationError) in
			try value.encode(to: encoder, context: &context)
		}
	}

	mutating func optional<T: ControlValue>(
		_ name: String,
		_ value: T?,
		ordinal: inout Int,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		guard let value else { return }
		try field(name, value, ordinal: &ordinal, context: &context)
	}
}
