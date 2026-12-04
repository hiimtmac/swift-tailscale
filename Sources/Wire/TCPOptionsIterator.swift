// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only borrow with an independent cursor. END and errors discard the
/// remaining bytes; after either, all subsequent calls return nil.
///
/// Uses typed throws instead of Rust's Iterator<Item = Result<...>>. It does not
/// conform to IteratorProtocol, whose next() cannot throw. Copying the cursor
/// preserves independent progress without copying the underlying option bytes.
package struct TCPOptionsIterator: ~Escapable {
	private var storage: Span<UInt8>

	@_lifetime(copy bytes)
	package init(_ bytes: Span<UInt8>) {
		storage = bytes
	}

	package var rest: Span<UInt8> {
		@_lifetime(copy self)
		get { storage }
	}

	package mutating func next() throws(TCPOptionReadError) -> TCPOption? {
		guard !storage.isEmpty else { return nil }
		do throws(TCPOptionReadError) {
			switch storage[0] {
			case 0:
				finish()
				return nil
			case 1:
				storage = storage.extracting(1...)
				return .noop
			case 2:
				try requireSize(4)
				let value = storage.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian
				storage = storage.extracting(4...)
				return .maximumSegmentSize(value)
			case 3:
				try requireSize(3)
				let value = storage[2]
				storage = storage.extracting(3...)
				return .windowScale(value)
			case 4:
				try requireSize(2)
				storage = storage.extracting(2...)
				return .selectiveAcknowledgmentPermitted
			case 5:
				guard storage.count >= 2 else {
					throw TCPOptionReadError.unexpectedEnd(optionID: 5, expected: 2, actual: storage.count)
				}
				let length = storage[1]
				// Kind and length bytes plus one to four 8-byte blocks.
				guard length == 10 || length == 18 || length == 26 || length == 34 else {
					throw TCPOptionReadError.unexpectedSize(optionID: 5, size: length)
				}
				guard storage.count >= Int(length) else {
					throw TCPOptionReadError.unexpectedEnd(
						optionID: 5,
						expected: length,
						actual: storage.count
					)
				}
				let blocks = TCPSelectiveAcknowledgment(validated: storage.extracting(..<Int(length)))
				storage = storage.extracting(Int(length)...)
				return .selectiveAcknowledgment(blocks)
			case 8:
				try requireSize(10)
				let value = storage.bytes.load(fromByteOffset: 2, as: UInt32.self).bigEndian
				let echo = storage.bytes.load(fromByteOffset: 6, as: UInt32.self).bigEndian
				storage = storage.extracting(10...)
				return .timestamp(value: value, echo: echo)
			default:
				throw TCPOptionReadError.unknownID(storage[0])
			}
		} catch {
			finish()
			throw error
		}
	}

	private func requireSize(_ expected: UInt8) throws(TCPOptionReadError) {
		// Reference precedence: available bytes before the fixed length byte.
		guard storage.count >= Int(expected) else {
			throw .unexpectedEnd(optionID: storage[0], expected: expected, actual: storage.count)
		}
		guard storage[1] == expected else {
			throw .unexpectedSize(optionID: storage[0], size: storage[1])
		}
	}

	private mutating func finish() {
		storage = storage.extracting(storage.count...)
	}
}
