// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Serialization
import SerializationJSON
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
		#expect(throws: DeserializationError.self) {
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
		#expect(throws: DeserializationError.self) {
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
		_ = try JSONDeserializer().deserialize(JSONIgnoredValue.self, from: text.utf8Span)
	}

	// serde_json 1.0.154 tests/test.rs test_stack_overflow, the Rust reference's
	// parser: 127 nested arrays parse and the 128th is a recursion-limit error.
	@Test("test_stack_overflow: 127 nested containers pass the punctuation scan; the 128th is rejected")
	func nestingLimit() throws {
		#expect(GoJSONSyntax.maximumNestingDepth == 127)
		let accepted = String(repeating: "[", count: 127) + String(repeating: "]", count: 127)
		try GoJSONSyntax.validatePunctuation(accepted.utf8Span.span)
		let objects = String(repeating: "{\"a\":", count: 127) + "0" + String(repeating: "}", count: 127)
		try GoJSONSyntax.validatePunctuation(objects.utf8Span.span)
		// Brackets inside strings are text, not nesting.
		let quoted = "[\"" + String(repeating: "[", count: 200) + "\\\"\"]"
		try GoJSONSyntax.validatePunctuation(quoted.utf8Span.span)
		for rejected in ["[" + accepted + "]", String(repeating: "[", count: 129), "{\"a\":" + objects + "}"] {
			#expect(throws: DeserializationError.self) {
				try GoJSONSyntax.validatePunctuation(rejected.utf8Span.span)
			}
		}
	}
}
