// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import NewCodable
import Testing

@Suite("Shared Go JSON policy")
struct GoJSONPolicyTests {
	@Test(
		"ASCII schema keys use simple Unicode folding",
		arguments: [
			("version", "version", true), ("version", "VERSION", true),
			("version", "Version", true), ("version", "verſion", true),
			("key", "KEY", true), ("ss", "ß", false), ("version", "versions", false),
			("version", "versio", false), ("version", "verśion", false),
		]
	)
	func folding(
		_ field: String,
		_ key: String,
		_ expected: Bool
	) {
		let actual = GoJSONField(field).matches(key.utf8Span)
		#expect(actual == expected)
	}

	@Test(
		"Trailing commas reject at every depth",
		arguments: [
			"[1,]", "{\"a\":1,}", "{\"unknown\":[1, \n ]}", "[{\"a\":1,}]",
		]
	)
	func trailingComma(_ text: String) {
		#expect(throws: CodingError.Decoding.self) {
			try GoJSONSyntax.validatePunctuation(text.utf8Span.span)
		}
	}

	@Test(
		"Punctuation inside strings is inert",
		arguments: [
			#"{"unknown":[",}",",]",{"x":"escaped\"quote"}]}"#, "{}", "null", "[1,2]",
		]
	)
	func strings(_ text: String) throws {
		try GoJSONSyntax.validatePunctuation(text.utf8Span.span)
	}

	@Test(
		"Object keys start with a quote after commas",
		arguments: [
			#"{"version":2,x":3}"#,
			#"{"a":1,?b":2}"#,
			#"{"a":1, b":2}"#,
			#"{"a":1,{"b":2}}"#,
			#"[{"a":1,x":2}]"#,
			#"{"unknown":{"a":1,x":2}}"#,
		]
	)
	func malformedKeys(_ text: String) {
		#expect(throws: CodingError.Decoding.self) {
			try GoJSONSyntax.validatePunctuation(text.utf8Span.span)
		}
	}

	@Test(
		"Nested objects, arrays and empty containers retain valid punctuation",
		arguments: [
			#"{"a":[1,2,{"b":true}],"c":{}}"#,
			#"[{"a":1,"b":2},[],{},[null,false]]"#,
			#"{"a":"x\\\"y","b":[",}",",]"]}"#,
		]
	)
	func nestedPunctuation(_ text: String) throws {
		try GoJSONSyntax.validatePunctuation(text.utf8Span.span)
		_ = try NewJSONDecoder().decode(JSONIgnoredValue.self, from: text.utf8Span)
	}

	@Test("Punctuation stack has the existing decoder's bounded nesting limit")
	func nestingLimit() throws {
		let accepted = String(repeating: "[", count: 512) + "0" + String(repeating: "]", count: 512)
		try GoJSONSyntax.validatePunctuation(accepted.utf8Span.span)
		let rejected = "[" + accepted + "]"
		#expect(throws: CodingError.Decoding.self) {
			try GoJSONSyntax.validatePunctuation(rejected.utf8Span.span)
		}
	}
}
