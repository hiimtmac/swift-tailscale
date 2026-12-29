// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR

// Matches fxamacker/cbor v2.9.3 with the decoder options in Go v1.106.3 `tka/tka.go`.

extension CBORItem {
	init(lockMessage bytes: Span<UInt8>) throws(TailnetLockError) {
		do {
			try self.init(
				decoding: bytes,
				options: CBORDecodingOptions(
					maximumNesting: 16,
					maximumArrayElements: 4096,
					maximumMapPairs: 1024,
					allowsTags: false,
					allowsIndefiniteLengths: false
				)
			)
		} catch {
			throw .encoding(error)
		}
	}
}

// Conversions follow Go's: null leaves a zero value, and an unassigned simple
// value converts like an integer. Messages are hashed after re-encoding, so
// accepting a different set here would compute a different hash.
extension CBORItem {
	func integer<T: FixedWidthInteger & UnsignedInteger>(
		as type: T.Type = T.self
	) throws(TailnetLockError) -> T {
		let value: UInt64
		switch self {
		case .null, .undefined: return 0
		case .unsigned(let number): value = number
		case .simple(let number): value = UInt64(number)
		default: throw .invalidField
		}
		guard let result = T(exactly: value) else { throw .invalidField }
		return result
	}

	/// Go's `[]byte`: nil for null, and also an array of small integers.
	func byteString() throws(TailnetLockError) -> [UInt8]? {
		switch self {
		case .null, .undefined: return nil
		case .bytes(let bytes): return bytes
		case .array(let elements):
			var bytes: [UInt8] = []
			for element in elements { bytes.append(try element.integer()) }
			return bytes
		default: throw .invalidField
		}
	}

	func string() throws(TailnetLockError) -> String {
		switch self {
		case .null, .undefined: return ""
		case .text(let bytes):
			guard let text = String(validating: bytes, as: UTF8.self) else { throw .invalidField }
			return text
		default: throw .invalidField
		}
	}

	func elements() throws(TailnetLockError) -> [CBORItem]? {
		switch self {
		case .null, .undefined: return nil
		case .array(let elements): return elements
		default: throw .invalidField
		}
	}

	/// Go's `map[string]string`, keyed by UTF-8 bytes: Swift strings compare
	/// canonically equivalent spellings as equal, and Go keeps them apart.
	func stringMap() throws(TailnetLockError) -> [[UInt8]: String]? {
		switch self {
		case .null, .undefined: return nil
		case .map(let pairs):
			var result: [[UInt8]: String] = [:]
			for pair in pairs {
				let key = Array(try pair.key.string().utf8)
				guard result.updateValue(try pair.value.string(), forKey: key) == nil else {
					throw .duplicateField
				}
			}
			return result
		default: throw .invalidField
		}
	}

	/// The integer-keyed fields of a Go struct; null is the zero struct. Unknown
	/// fields are ignored, but every key must be a unique integer or text.
	func fields() throws(TailnetLockError) -> [Int64: CBORItem] {
		if isNull { return [:] }
		guard case .map(let pairs) = self else { throw .invalidField }
		var result: [Int64: CBORItem] = [:]
		var names: Set<[UInt8]> = []
		for pair in pairs {
			switch pair.key {
			case .unsigned(let number):
				guard let key = Int64(exactly: number) else { throw .invalidField }
				guard result.updateValue(pair.value, forKey: key) == nil else { throw .duplicateField }
			case .negative(let number):
				guard let magnitude = Int64(exactly: number) else { throw .invalidField }
				guard result.updateValue(pair.value, forKey: ~magnitude) == nil else {
					throw .duplicateField
				}
			case .text(let name):
				guard String(validating: name, as: UTF8.self) != nil else { throw .invalidField }
				guard names.insert(name).inserted else { throw .duplicateField }
			default: throw .invalidField
			}
		}
		return result
	}
}
