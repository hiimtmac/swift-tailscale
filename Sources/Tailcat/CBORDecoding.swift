// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR

/// Typed decoding with the rules `fxamacker/cbor` v2.9.3 applies when Go
/// Tailcat unmarshals an address into its wire structs. Null and undefined
/// decode to a field's zero value (`nil` here). Tags 0 and 1 are accepted only
/// on text and integer targets with matching content, tags 2 and 3 (bignums)
/// only on integer targets, and every other tag is ignored. The pinned
/// reference fixtures in `TailcatTests` lock these rules in.
extension CBORItem {
	/// Parses with the default limits of the decoder that Go Tailcat uses.
	init(decoding bytes: Span<UInt8>) throws(CBORError) {
		try self.init(
			decoding: bytes,
			options: CBORDecodingOptions(
				maximumNesting: 32,
				maximumArrayElements: 131_072,
				maximumMapPairs: 131_072,
				allowsTags: true,
				allowsIndefiniteLengths: true
			)
		)
	}

	enum Target {
		case integer
		case text
		case other
	}

	/// The item with ignorable tags removed, or a bignum converted to an integer.
	func untagged(for target: Target) throws(AddressError) -> CBORItem {
		var item = self
		while case .tag(let number, let content) = item {
			switch number {
			case 0:
				guard target == .text, case .text = content else {
					throw .invalidField
				}
			case 1:
				switch (target, content) {
				case (.integer, .unsigned), (.integer, .negative):
					break
				default:
					throw .invalidField
				}
			case 2, 3:
				guard target == .integer, case .bytes(let magnitude) = content else {
					throw .invalidField
				}
				let significant = magnitude.drop { $0 == 0 }
				guard significant.count <= 8 else {
					throw .invalidField
				}
				let value = significant.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
				return number == 2 ? .unsigned(value) : .negative(value)
			default:
				break
			}
			item = content
		}
		return item
	}

	/// A Go `int`/`int64` field (Tailcat's supported platforms have 64-bit `int`).
	func integer() throws(AddressError) -> Int64? {
		switch try untagged(for: .integer) {
		case .null, .undefined:
			return nil
		case .unsigned(let value) where value <= UInt64(Int64.max):
			return Int64(value)
		case .negative(let value) where value <= UInt64(Int64.max):
			return -1 - Int64(value)
		case .simple(let value):
			return Int64(value)
		default:
			throw .invalidField
		}
	}

	func text() throws(AddressError) -> String? {
		switch try untagged(for: .text) {
		case .null, .undefined:
			return nil
		case .text(let bytes):
			guard let text = String(validating: bytes, as: UTF8.self) else {
				throw .invalidField
			}
			return text
		default:
			throw .invalidField
		}
	}

	func boolean() throws(AddressError) -> Bool? {
		switch try untagged(for: .other) {
		case .null, .undefined:
			return nil
		case .boolean(let value):
			return value
		default:
			throw .invalidField
		}
	}

	/// A Go `[]byte` field: a byte string of any length.
	func byteString() throws(AddressError) -> [UInt8]? {
		switch try untagged(for: .other) {
		case .null, .undefined:
			return nil
		case .bytes(let bytes):
			return bytes
		default:
			throw .invalidField
		}
	}

	/// A Go `encoding.BinaryUnmarshaler` key type that requires exactly 32 bytes.
	func key() throws(AddressError) -> InlineArray<32, UInt8>? {
		switch try untagged(for: .other) {
		case .null, .undefined:
			return nil
		case .bytes(let bytes) where bytes.count == 32:
			return InlineArray { bytes[$0] }
		default:
			throw .invalidField
		}
	}

	/// A Go slice of struct pointers; null elements stay `nil` for the caller to reject.
	func array<Element>(
		_ element: (CBORItem) throws(AddressError) -> Element?
	) throws(AddressError) -> [Element?]? {
		switch try untagged(for: .other) {
		case .null, .undefined:
			return nil
		case .array(let items):
			var elements: [Element?] = []
			for item in items {
				try elements.append(item.isNull ? nil : element(item))
			}
			return elements
		default:
			throw .invalidField
		}
	}

	/// Visits a Go struct's fields. `names` are the struct's CBOR field names;
	/// `body` receives a field index once, for the first map key matching it
	/// exactly or, failing that, ignoring ASCII case. Integer keys and
	/// unknown names are skipped; any other key type is an error. Returns
	/// false for null or undefined, which leave the struct zero.
	@discardableResult
	func fields(
		_ names: [String],
		_ body: (Int, CBORItem) throws(AddressError) -> Void
	) throws(AddressError) -> Bool {
		let pairs: [(key: CBORItem, value: CBORItem)]
		switch try untagged(for: .other) {
		case .null, .undefined:
			return false
		case .map(let entries):
			pairs = entries
		default:
			throw .invalidField
		}
		var found = Set<Int>()
		for (key, value) in pairs {
			let name: String
			switch key {
			case .text(let bytes):
				guard let text = String(validating: bytes, as: UTF8.self) else {
					throw .invalidField
				}
				name = text
			case .unsigned(let number) where number <= UInt64(Int64.max):
				continue
			case .negative(let number) where number <= UInt64(Int64.max):
				continue
			default:
				throw .invalidField
			}
			let index =
				names.firstIndex(of: name)
				?? names.firstIndex { $0.utf8.count == name.utf8.count && $0.lowercased() == name.asciiLowercased }
			guard let index, found.insert(index).inserted else {
				continue
			}
			try body(index, value)
		}
		return true
	}
}

extension String {
	/// Lowercases only ASCII letters, matching Go's case-insensitive field
	/// fallback for the ASCII field names Tailcat uses.
	fileprivate var asciiLowercased: String {
		String(decoding: utf8.map { (0x41...0x5a).contains($0) ? $0 | 0x20 : $0 }, as: UTF8.self)
	}
}
