// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NewCodable

extension ParserFuzz {
	/// Arbitrary bytes exercise the unchanged upstream parser. Accepted values
	/// must survive encode/decode with their structure and number text preserved.
	package static func json(_ input: Span<UInt8>) {
		let bytes = input.extracting(..<min(input.count, 4096))
		let value: JSONPrimitive
		do {
			value = try NewJSONDecoder().decode(JSONPrimitive.self, from: bytes.bytes)
		} catch {
			return
		}
		do {
			let encoded: GrowableEncodingBytes = try NewJSONEncoder().encode(value)
			let decoded = try NewJSONDecoder().decode(JSONPrimitive.self, from: encoded.bytes)
			precondition(value == decoded)
		} catch {
			preconditionFailure("Accepted JSON failed to round-trip: \(error)")
		}
	}
}
