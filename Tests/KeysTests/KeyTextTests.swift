// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior from ts_keys/src/{macros,util,lib}.rs (v0.6.1).
// Upstream has no text unit tests. Go wire cases have separate fixture provenance.

import Keys
import Testing

@Suite("Keys::text")
struct KeyTextTests {
	@Test("all_public_purposes_and_export_wrapper")
	func publicPurposes() throws {
		let hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

		func check<P: KeyPurpose>(
			_: P.Type,
			prefix: String
		) throws {
			let key = PublicKey<P>(bytes: InlineArray { UInt8($0) })
			let text = prefix + ":" + hex
			#expect(key.description == text)
			#expect(key.debugDescription == text)
			#expect(try PublicKey<P>(text: text) == key)
			#expect(key.export().text == text)
			#expect(try Export<PublicKey<P>>(text: text).importKey() == key)
		}

		try check(Challenge.self, prefix: "chalpub")
		try check(DerpServer.self, prefix: "derp")
		try check(Disco.self, prefix: "discokey")
		try check(Machine.self, prefix: "mkey")
		try check(NetworkLock.self, prefix: "nlpub")
		try check(Node.self, prefix: "nodekey")
	}

	@Test("private_text_requires_explicit_export")
	func privatePurposes() throws {
		let text = "privkey:" + String(repeating: "a5", count: 32)

		func check<P: KeyAgreementPurpose>(_: P.Type) throws {
			let key = try PrivateKey<P>(text: text)
			#expect(key.description == "privkey:[redacted]")
			#expect(key.debugDescription == "privkey:[redacted]")
			let export = key.export()
			#expect(export.text == text)
			#expect(export.debugDescription == "privkey:[redacted]")
			let parsed = try Export<PrivateKey<P>>(text: text)
			let same = parsed.importKey() == key
			#expect(same)
		}

		try check(Disco.self)
		try check(Machine.self)
		try check(Node.self)
		for fixture in GoNetworkLock.cases {
			let text = "nlpriv:" + fixture.privateHex
			let key = try NetworkLockPrivateKey(text: text)
			#expect(key.description == "nlpriv:[redacted]")
			#expect(key.export().text == text)
			#expect(key.export().debugDescription == "nlpriv:[redacted]")
			#expect(key.publicKey.description == "nlpub:" + fixture.publicHex)
			let export = try Export<NetworkLockPrivateKey>(text: text)
			let same = export.importKey() == key
			#expect(same)
		}
	}

	@Test("keys_generated_by_Go_round_trip", arguments: GoKeyText.generated)
	func goGenerated(fixture: (purpose: String, privateText: String, publicText: String)) throws {
		switch fixture.purpose {
		case "node":
			let key = try NodePrivateKey(text: fixture.privateText)
			#expect(key.export().text == fixture.privateText)
			#expect(key.publicKey.description == fixture.publicText)
			#expect(try NodePublicKey(text: fixture.publicText) == key.publicKey)
		case "machine":
			let key = try MachinePrivateKey(text: fixture.privateText)
			#expect(key.export().text == fixture.privateText)
			#expect(key.publicKey.description == fixture.publicText)
			#expect(try MachinePublicKey(text: fixture.publicText) == key.publicKey)
		case "disco":
			#expect(try DiscoPublicKey(text: fixture.publicText).description == fixture.publicText)
		case "networkLock":
			let key = try NetworkLockPrivateKey(text: fixture.privateText)
			#expect(key.export().text == fixture.privateText)
			#expect(key.publicKey.description == fixture.publicText)
			#expect(try NetworkLockPublicKey(text: fixture.publicText) == key.publicKey)
		default: Issue.record("unknown fixture purpose")
		}
	}

	@Test("Go_acceptance_and_canonical_text", arguments: GoKeyText.parsing)
	func goParsing(fixture: (purpose: String, input: String, canonical: String?)) throws {
		func canonical() throws(KeyParseError) -> String {
			switch fixture.purpose {
			case "node": return try NodePublicKey(text: fixture.input).description
			case "machine": return try MachinePublicKey(text: fixture.input).description
			case "disco": return try DiscoPublicKey(text: fixture.input).description
			case "networkLock": return try NetworkLockPublicKey(text: fixture.input).description
			case "nodePrivate": return try Export<NodePrivateKey>(text: fixture.input).text
			case "networkLockPrivate":
				return try Export<NetworkLockPrivateKey>(text: fixture.input).text
			default: preconditionFailure("unknown fixture purpose")
			}
		}

		if let expected = fixture.canonical {
			#expect(try canonical() == expected)
		} else {
			#expect(throws: KeyParseError.self) { try canonical() }
		}
	}

	@Test("typed_errors_do_not_retain_input")
	func errors() {
		#expect(throws: KeyParseError.badPrefix) { try NodePublicKey(text: "") }
		#expect(throws: KeyParseError.badPrefix) {
			try NodePublicKey(text: "mkey:" + String(repeating: "00", count: 32))
		}
		#expect(throws: KeyParseError.wrongLength) { try NodePublicKey(text: "nodekey:00") }
		#expect(throws: KeyParseError.invalidFormat) {
			try NodePublicKey(text: "nodekey:" + String(repeating: "+0", count: 32))
		}
		#expect(throws: KeyParseError.wrongLength) {
			// Go's network-lock private encoding is 64 bytes, unlike pinned Rust.
			let key = try NetworkLockPrivateKey(text: "nlpriv:" + String(repeating: "00", count: 32))
			_ = key.description
		}
	}

	@Test("all_byte_values_and_every_invalid_digit_position")
	func exhaustiveHex() throws {
		for start in stride(from: 0, to: 256, by: 32) {
			let key = NodePublicKey(bytes: InlineArray { UInt8(start + $0) })
			let text = key.description
			#expect(try NodePublicKey(text: text) == key)
			let hex = String(text.dropFirst(8))
			#expect(try NodePublicKey(text: "nodekey:" + hex.uppercased()) == key)
		}
		for count in [64, 128] {
			for index in 0..<count {
				let prefix = count == 64 ? "privkey:" : "nlpriv:"
				let text =
					prefix + String(repeating: "a", count: index) + "z"
					+ String(repeating: "a", count: count - index - 1)
				#expect(throws: KeyParseError.invalidFormat) {
					if count == 64 {
						_ = try Export<NodePrivateKey>(text: text).text
					} else {
						_ = try Export<NetworkLockPrivateKey>(text: text).text
					}
				}
			}
		}
	}

	@Test("retained_text_outlives_key_and_export")
	func textLifetime() throws {
		func makeText() throws(KeyImportError) -> String {
			let key = try NodePrivateKey(bytes: InlineArray(repeating: 0xAB))
			return key.export().text
		}

		let text = try makeText()
		#expect(text == "privkey:" + String(repeating: "ab", count: 32))
		#expect(try Export<NodePrivateKey>(text: text).text == text)
	}
}

@Suite("Keys::text_mutation_corpus")
struct KeyTextMutationTests {
	@Test("every_byte_mutation_is_rejected_or_round_trips")
	func mutations() throws {
		let canonical = "nodekey:" + String(repeating: "a5", count: 32)
		let original = Array(canonical.utf8)
		for offset in original.indices {
			for value in UInt8.min...UInt8.max {
				var mutated = original
				mutated[offset] = value
				// Repair arbitrary invalid UTF-8 just as String input would; the parser
				// must reject the resulting non-ASCII payload without trapping.
				let text = String(decoding: mutated, as: UTF8.self)
				let valid =
					offset < 8
					? value == original[offset]
					: (48...57).contains(value) || (65...70).contains(value) || (97...102).contains(value)
				do {
					let key = try NodePublicKey(text: text)
					#expect(valid)
					#expect(try NodePublicKey(text: key.description) == key)
				} catch {
					#expect(!valid)
				}
			}
		}
		// Exercise UTF-8 sequences crossing the old Rust two-byte slice boundary.
		for scalar in ["é", "€", "💫", "\u{301}"] {
			for offset in 0..<64 {
				let text =
					"nodekey:" + String(repeating: "a", count: offset) + scalar
					+ String(repeating: "a", count: max(0, 64 - offset - scalar.utf8.count))
				#expect(throws: KeyParseError.self) { try NodePublicKey(text: text) }
			}
		}
	}
}
