// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Serialization
import SerializationJSON
import Testing

@Suite("Unknown JSON values remain syntax checked")
struct JSONIgnoredValueTests {
	@Test(
		"Arbitrary precision is preserved by avoiding numeric conversion",
		arguments: [
			"1e100000", "-1e-100000", "1844674407370955161600000000000000",
			#"{"nested":[null,true,"escaped\"text",{"number":1e10000}]}"#,
		]
	)
	func arbitraryPrecision(_ text: String) throws {
		_ = try JSONDeserializer().deserialize(JSONIgnoredValue.self, from: text.utf8Span)
	}

	@Test(
		"Invalid numeric and string spelling rejects",
		arguments: [
			"01", "-01", "1e", "1e+", "1.", "1+2", "--1", "1.2.3", "-",
			#""\q""#, #""\u000g""#, #"{"unknown":[{"number":1e+}]}"#,
		]
	)
	func invalid(_ text: String) {
		#expect(throws: DeserializationError.self) {
			try JSONDeserializer().deserialize(JSONIgnoredValue.self, from: text.utf8Span)
		}
	}
}
