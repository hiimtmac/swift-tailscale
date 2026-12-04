// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NewCodable
import Synchronization

/// Shared only between an opaque model value and its pending decode request.
/// The boundary finalizes the text before returning any model to a caller.
final class ControlJSONFragment: Sendable {
	private let storage = Mutex<String?>(nil)

	func resolve(_ text: String) throws(ControlJSONError) {
		try storage.withLock { value throws(ControlJSONError) in
			guard value == nil else { throw .invalidJSON }
			value = text
		}
	}

	var text: String {
		storage.withLock { value in
			// An unresolved model never leaves ControlJSON.decode.
			precondition(value != nil)
			return value!
		}
	}
}

struct ControlJSONPath {
	private var ordinals = InlineArray<512, Int>(repeating: 0)
	private(set) var depth = 0

	mutating func push(_ ordinal: Int) throws(CodingError.Decoding) {
		guard depth < ordinals.count else { throw .init(kind: .dataCorrupted) }
		ordinals[depth] = ordinal
		depth += 1
	}

	mutating func pushEncoding(_ ordinal: Int) throws(CodingError.Encoding) {
		guard depth < ordinals.count else {
			throw CodingError.invalidEncodedValue(valueDescription: "JSON nesting exceeds 512")
		}
		ordinals[depth] = ordinal
		depth += 1
	}

	mutating func pop() {
		depth -= 1
	}

	func snapshot() -> [Int] {
		(0..<depth).map { ordinals[$0] }
	}

	func isPrefix(of path: [Int]) -> Bool {
		guard depth <= path.count else { return false }
		for index in 0..<depth where ordinals[index] != path[index] { return false }
		return true
	}
}

package struct ControlDecodingContext {
	struct Request {
		let path: [Int]
		let fragment: ControlJSONFragment
	}
	var path = ControlJSONPath()
	var requests: [Request] = []
}

package struct ControlEncodingContext {
	struct Request: Sendable {
		let path: [Int]
		let text: String
	}
	var path = ControlJSONPath()
	var requests: [Request] = []
}

/// Extract only requested opaque values from already validated JSON. Object
/// members and array elements use source ordinals, so aliases and duplicate keys
/// remain distinct without decoding keys or indexing every field in the document.
struct ControlJSONFragmentScanner: ~Escapable {
	let bytes: Span<UInt8>
	let requests: [[Int]]
	var ranges: [Range<Int>] = []
	var path = ControlJSONPath()
	var index = 0
	var nextRequest = 0

	@_lifetime(copy bytes)
	init(
		bytes: Span<UInt8>,
		requests: [[Int]]
	) {
		self.bytes = bytes
		self.requests = requests
	}

	mutating func scan() throws(ControlJSONError) -> [Range<Int>] {
		guard !requests.isEmpty else { return [] }
		ranges.reserveCapacity(requests.count)
		skipWhitespace()
		try visit()
		guard nextRequest == requests.count else { throw .invalidJSON }
		return ranges
	}

	private mutating func skipWhitespace() {
		while index < bytes.count {
			let byte = bytes[index]
			guard byte == 32 || byte == 9 || byte == 10 || byte == 13 else { return }
			index += 1
		}
	}

	private mutating func skipString() throws(ControlJSONError) {
		guard index < bytes.count, bytes[index] == 34 else { throw .invalidJSON }
		index += 1
		while index < bytes.count {
			let byte = bytes[index]
			index += 1
			if byte == 34 { return }
			if byte == 92 { index += 1 }
		}
		throw .invalidJSON
	}

	private mutating func skipValue() throws(ControlJSONError) {
		guard index < bytes.count else { throw .invalidJSON }
		let first = bytes[index]
		// ASCII: 34 '"', 44 ',', 58 ':', 91/93 '[' ']', 92 '\', 123/125 '{' '}'.
		switch first {
		case 34: try skipString()
		case 91, 123:
			var depth = 0
			repeat {
				guard index < bytes.count else { throw .invalidJSON }
				let byte = bytes[index]
				if byte == 34 {
					try skipString()
				} else {
					if byte == 91 || byte == 123 { depth += 1 }
					if byte == 93 || byte == 125 { depth -= 1 }
					index += 1
				}
			} while depth > 0
		default:
			let start = index
			while index < bytes.count {
				let byte = bytes[index]
				if byte == 44 || byte == 93 || byte == 125 || byte == 32 || byte == 9
					|| byte == 10 || byte == 13
				{
					break
				}
				index += 1
			}
			guard index > start else { throw .invalidJSON }
		}
	}

	private mutating func visit() throws(ControlJSONError) {
		guard nextRequest < requests.count, path.isPrefix(of: requests[nextRequest]) else {
			try skipValue()
			return
		}
		if path.depth == requests[nextRequest].count {
			let start = index
			try skipValue()
			ranges.append(start..<index)
			nextRequest += 1
			return
		}
		guard index < bytes.count else { throw .invalidJSON }
		let object = bytes[index] == 123
		guard object || bytes[index] == 91 else { throw .invalidJSON }
		let end: UInt8 = object ? 125 : 93
		index += 1
		skipWhitespace()
		var ordinal = 0
		while index < bytes.count, bytes[index] != end {
			if object {
				try skipString()
				skipWhitespace()
				guard index < bytes.count, bytes[index] == 58 else { throw .invalidJSON }
				index += 1
				skipWhitespace()
			}
			do { try path.push(ordinal) } catch {
				throw .invalidJSON
			}
			try visit()
			path.pop()
			ordinal += 1
			skipWhitespace()
			guard index < bytes.count else { throw .invalidJSON }
			if bytes[index] == end { break }
			guard bytes[index] == 44 else { throw .invalidJSON }
			index += 1
			skipWhitespace()
		}
		guard index < bytes.count, bytes[index] == end else { throw .invalidJSON }
		index += 1
	}
}
