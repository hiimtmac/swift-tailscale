// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// RustCrypto test paths and vectors retained; see Fixtures/SalsaVectors.swift.
import Testing

@testable import CryptoPrimitives

@Suite("salsa20::tests")
struct Salsa20Tests {
	@Test("salsa20_key1_iv0")
	func keyBit() {
		checkBlocks("KEY1", "IV0", "EXPECTED_KEY1_IV0")
	}

	@Test("salsa20_key0_iv1")
	func nonceLowBit() {
		checkBlocks("KEY0", "IV1", "EXPECTED_KEY0_IV1")
	}

	@Test("salsa20_key0_ivhi")
	func nonceHighBit() {
		checkBlocks("KEY0", "IVHI", "EXPECTED_KEY0_IVHI")
	}

	@Test("salsa20_long")
	func multipleBlocks() {
		checkBlocks("KEY_LONG", "IV_LONG", "EXPECTED_LONG")
	}

	private func checkBlocks(
		_ keyName: String,
		_ nonceName: String,
		_ expectedName: String
	) {
		let key = salsaVector(keyName)
		let nonce = salsaVector(nonceName)
		let expected = salsaVector(expectedName)
		for offset in stride(from: 0, to: expected.count, by: 64) {
			var output = InlineArray<64, UInt8>(repeating: 0)
			Salsa20.block(key: key.span, nonce: nonce.span, counter: UInt64(offset / 64), into: &output)
			#expect((0..<64).map { output[$0] } == Array(expected[offset..<(offset + 64)]))
		}
	}

	@Test("xsalsa20_encrypt_zeros")
	func extendedNonceZeros() {
		let block = extendedNonceBlock()
		#expect((0..<64).map { block[$0] } == salsaVector("EXPECTED_XSALSA20_ZEROS"))
	}

	@Test("xsalsa20_encrypt_hello_world")
	func extendedNonceMessage() {
		let block = extendedNonceBlock()
		let message = Array("Hello world!".utf8)
		#expect(
			message.indices.map { message[$0] ^ block[$0] }
				== salsaVector("EXPECTED_XSALSA20_HELLO_WORLD")
		)
	}

	private func extendedNonceBlock() -> InlineArray<64, UInt8> {
		let key = Array("this is 32-byte key for xsalsa20".utf8)
		let nonce = Array("24-byte nonce for xsalsa".utf8)
		var subkey = InlineArray<32, UInt8>(repeating: 0)
		Salsa20.derive(key: key.span, input: nonce.span.extracting(..<16), into: &subkey)
		var block = InlineArray<64, UInt8>(repeating: 0)
		Salsa20.block(key: subkey.span, nonce: nonce.span.extracting(16...), counter: 0, into: &block)
		return block
	}
}

func naclHex(_ text: String) -> [UInt8] {
	let bytes = Array(text.utf8)
	return stride(from: 0, to: bytes.count, by: 2).map {
		UInt8(String(decoding: bytes[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
	}
}

func salsaVector(_ name: String) -> [UInt8] {
	if name == "KEY0" { return [UInt8](repeating: 0, count: 32) }
	if name == "IV0" { return [UInt8](repeating: 0, count: 8) }
	let line = salsaVectors.split(separator: "\n").first { $0.hasPrefix(name + "|") }!
	return naclHex(String(line.split(separator: "|")[1]))
}
