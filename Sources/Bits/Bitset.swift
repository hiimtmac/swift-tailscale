// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package typealias Bitset256 = Bitset<4>

/// A fixed-size, non-allocating set of nonnegative integer indices.
/// Each word is one `UInt64` holding 64 membership flags: `Bitset<4>` holds 256.
/// Index `bit` occupies position `bit % 64` in word `bit / 64`.
// Keep in-module 256-bit specializations for callers that retain module calls.
// ABI-visible package types let serialized bodies specialize without SPI imports.
// Without them, separately compiled benchmark callers kept measured bitmap calls
// (bitset.search took twice as long).
@usableFromInline package struct Bitset<let wordCount: Int>: Sendable, Hashable, Comparable {
	@usableFromInline var storage: InlineArray<wordCount, UInt64>

	@inlinable
	package init() {
		storage = InlineArray(repeating: 0)
	}

	@inlinable
	package init(words: consuming InlineArray<wordCount, UInt64>) {
		storage = words
	}

	package init(bits: Span<Int>) {
		self.init()
		#if APPLE_26_SUBSTITUTES
			for index in bits.indices {
				let bit = bits[index]
				set(bit)
			}
		#else
			for bit in bits { set(bit) }
		#endif
	}

	/// All bits below the exclusive upper bound. Matches the reference's word-boundary checks.
	@inlinable
	package init(bitsUpTo end: Int) {
		precondition(end >= 0)
		self.init()
		let fullWords = end / 64
		for i in 0..<fullWords { storage[i] = .max }
		if fullWords < wordCount { storage[fullWords] = (UInt64(1) << (end % 64)) - 1 }
	}

	@inlinable
	package static var empty: Self { Self() }
	package static var full: Self { Self(words: InlineArray(repeating: .max)) }
	package static var bitCount: Int { wordCount * 64 }

	@inlinable
	package var words: Span<UInt64> {
		@_lifetime(borrow self)
		get { storage.span }
	}

	@inlinable
	package mutating func set(_ bit: Int) {
		precondition(bit >= 0)
		storage[bit / 64] |= UInt64(1) << (bit & 63)
	}

	@inlinable
	package mutating func clear(_ bit: Int) {
		precondition(bit >= 0)
		storage[bit / 64] &= ~(UInt64(1) << (bit & 63))
	}

	@inlinable
	package func test(_ bit: Int) -> Bool {
		precondition(bit >= 0)
		return storage[bit / 64] & (UInt64(1) << (bit & 63)) != 0
	}

	@inline(always)
	package var firstSet: Int? {
		@specialized(where wordCount == 4)
		get {
			for i in 0..<wordCount where storage[i] != 0 {
				return i * 64 + storage[i].trailingZeroBitCount
			}
			return nil
		}
	}

	/// Includes `bit` itself. An out-of-range index traps, as in Rust.
	@specialized(where wordCount == 4)
	@inline(always)
	package func nextSet(_ bit: Int) -> Int? {
		precondition(bit >= 0)
		let word = bit / 64
		let first = storage[word] >> (bit & 63)
		if first != 0 { return bit + first.trailingZeroBitCount }
		for i in (word + 1)..<wordCount where storage[i] != 0 {
			return i * 64 + storage[i].trailingZeroBitCount
		}
		return nil
	}

	@inline(always)
	package var lastSet: Int? {
		@specialized(where wordCount == 4)
		get {
			// The reference's N_WORDS - 1 traps for a zero-word bitset.
			precondition(wordCount > 0)
			for i in (0..<wordCount).reversed() where storage[i] != 0 {
				return i * 64 + 63 - storage[i].leadingZeroBitCount
			}
			return nil
		}
	}

	@inlinable
	package var isEmpty: Bool {
		for i in 0..<wordCount where storage[i] != 0 { return false }
		return true
	}

	@inlinable
	package var countOnes: Int {
		@specialized(where wordCount == 4)
		get {
			var count = 0
			for i in 0..<wordCount { count += storage[i].nonzeroBitCount }
			return count
		}
	}

	@specialized(where wordCount == 4)
	@inline(always)
	package func intersects(_ other: borrowing Self) -> Bool {
		for i in 0..<wordCount where storage[i] & other.storage[i] != 0 { return true }
		return false
	}

	@specialized(where wordCount == 4)
	@inline(always)
	package func intersectionTop(_ other: borrowing Self) -> Int? {
		for i in (0..<wordCount).reversed() {
			let shared = storage[i] & other.storage[i]
			if shared != 0 { return i * 64 + 63 - shared.leadingZeroBitCount }
		}
		return nil
	}

	@inlinable
	package mutating func formUnion(_ other: borrowing Self) {
		for i in 0..<wordCount { storage[i] |= other.storage[i] }
	}

	@inlinable
	package mutating func formIntersection(_ other: borrowing Self) {
		for i in 0..<wordCount { storage[i] &= other.storage[i] }
	}

	@inlinable
	package mutating func invert() {
		for i in 0..<wordCount { storage[i] = ~storage[i] }
	}

	/// Resize preserves the pinned reference's behavior: growing traps because
	/// its copy_from_slice requires equal source and destination lengths.
	package func resized<let newWordCount: Int>(
		to: Bitset<newWordCount>.Type,
		fillingWith value: Bool
	) -> Bitset<newWordCount> {
		precondition(newWordCount <= wordCount, "ts_bitset (tailscale-rs v0.7.1) cannot grow a fixed bitset")
		var result = InlineArray<newWordCount, UInt64>(repeating: value ? .max : 0)
		for i in 0..<newWordCount { result[i] = storage[i] }
		return Bitset<newWordCount>(words: result)
	}

	package static func buildRankMask(_ bit: Int) -> Self {
		precondition(bit >= 0)
		let end = bit + 1
		return Self(
			words: InlineArray { i in
				if i < end / 64 { return .max }
				if i > end / 64 { return 0 }
				return (UInt64(1) << (end % 64)) - 1
			}
		)
	}

	/// Number of set bits up to and including `bit`.
	package func rank(_ bit: Int) -> Int {
		(self & Self.buildRankMask(bit)).countOnes
	}

	@_lifetime(borrow self)
	package func bits() -> SetBits {
		SetBits(words: storage.span, startingAt: 0)
	}

	package mutating func unboundedShiftLeftInPlace(_ amount: UInt32) {
		guard UInt64(amount) < UInt64(Self.bitCount) else {
			self = .empty
			return
		}
		let shiftWords = Int(amount) / 64
		let shiftBits = Int(amount) % 64
		for target in (shiftWords..<wordCount).reversed() {
			let source = target - shiftWords
			let previous = source == 0 ? 0 : storage[source - 1]
			// Swift's non-masking shifts, like Rust's unbounded shifts, yield zero at 64.
			storage[target] = (storage[source] << shiftBits) | (previous >> (64 - shiftBits))
		}
		for i in 0..<shiftWords { storage[i] = 0 }
	}

	package mutating func unboundedShiftRightInPlace(_ amount: UInt32) {
		guard UInt64(amount) < UInt64(Self.bitCount) else {
			self = .empty
			return
		}
		let shiftWords = Int(amount) / 64
		let shiftBits = Int(amount) % 64
		for target in 0..<(wordCount - shiftWords) {
			let source = target + shiftWords
			let next = source + 1 == wordCount ? 0 : storage[source + 1]
			storage[target] = (storage[source] >> shiftBits) | (next << (64 - shiftBits))
		}
		for i in (wordCount - shiftWords)..<wordCount { storage[i] = 0 }
	}

	package consuming func unboundedShiftLeft(_ amount: UInt32) -> Self {
		unboundedShiftLeftInPlace(amount)
		return self
	}

	package consuming func unboundedShiftRight(_ amount: UInt32) -> Self {
		unboundedShiftRightInPlace(amount)
		return self
	}

	@specialized(where wordCount == 4)
	@inlinable
	package static func & (
		lhs: consuming Self,
		rhs: borrowing Self
	) -> Self {
		lhs.formIntersection(rhs)
		return lhs
	}

	@specialized(where wordCount == 4)
	@inlinable
	package static func | (
		lhs: consuming Self,
		rhs: borrowing Self
	) -> Self {
		lhs.formUnion(rhs)
		return lhs
	}

	package static func &= (
		lhs: inout Self,
		rhs: borrowing Self
	) {
		lhs.formIntersection(rhs)
	}

	package static func |= (
		lhs: inout Self,
		rhs: borrowing Self
	) {
		lhs.formUnion(rhs)
	}

	@specialized(where wordCount == 4)
	@inlinable
	package static prefix func ~ (value: consuming Self) -> Self {
		value.invert()
		return value
	}

	package static func << <Amount: BinaryInteger>(
		lhs: consuming Self,
		rhs: Amount
	) -> Self {
		lhs <<= rhs
		return lhs
	}

	package static func >> <Amount: BinaryInteger>(
		lhs: consuming Self,
		rhs: Amount
	) -> Self {
		lhs >>= rhs
		return lhs
	}

	package static func <<= <Amount: BinaryInteger>(
		lhs: inout Self,
		rhs: Amount
	) {
		precondition(rhs >= 0 && rhs < bitCount, "invalid left shift")
		lhs.unboundedShiftLeftInPlace(UInt32(rhs))
	}

	package static func >>= <Amount: BinaryInteger>(
		lhs: inout Self,
		rhs: Amount
	) {
		precondition(rhs >= 0 && rhs < bitCount, "invalid right shift")
		lhs.unboundedShiftRightInPlace(UInt32(rhs))
	}

	@usableFromInline package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		for i in 0..<wordCount where lhs.storage[i] != rhs.storage[i] { return false }
		return true
	}

	/// Rust orders the backing words lexicographically, starting at word zero.
	@usableFromInline package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		for i in 0..<wordCount where lhs.storage[i] != rhs.storage[i] {
			return lhs.storage[i] < rhs.storage[i]
		}
		return false
	}

	@usableFromInline package func hash(into hasher: inout Hasher) {
		for i in 0..<wordCount { hasher.combine(storage[i]) }
	}
}

extension Bitset where wordCount == 4 {
	// Concrete entry points avoid Swift 6.4's metadata/stack setup before the
	// generic @specialized fast path; they cut a measured 1,024-input operator
	// batch from 95 to 7.6 µs.
	// Keep the generic operators for other word counts.
	@inline(always)
	package static func & (
		lhs: borrowing Self,
		rhs: borrowing Self
	) -> Self {
		Self(words: [
			lhs.storage[0] & rhs.storage[0],
			lhs.storage[1] & rhs.storage[1],
			lhs.storage[2] & rhs.storage[2],
			lhs.storage[3] & rhs.storage[3],
		])
	}

	@inlinable
	package static prefix func ~ (value: borrowing Self) -> Self {
		Self(words: [~value.storage[0], ~value.storage[1], ~value.storage[2], ~value.storage[3]])
	}

	@inlinable
	package static func | (
		lhs: borrowing Self,
		rhs: borrowing Self
	) -> Self {
		Self(words: [
			lhs.storage[0] | rhs.storage[0],
			lhs.storage[1] | rhs.storage[1],
			lhs.storage[2] | rhs.storage[2],
			lhs.storage[3] | rhs.storage[3],
		])
	}

	/// The reference's default `lut` feature uses this same 8 KiB rank-mask table.
	#if APPLE_26_SUBSTITUTES
		// The Apple-only inlinable storageIndex needs this boundary visible.
		@usableFromInline
	#endif
	package func rank256(_ bit: Int) -> Int {
		(self & rankMasks256[bit]).countOnes
	}

	@_lifetime(borrow self)
	package func bits(after bit: UInt8) -> SetBits {
		SetBits(words: storage.span, startingAt: Int(bit) + 1)
	}
}

private let rankMasks256 = InlineArray<256, Bitset256> { Bitset256.buildRankMask($0) }

extension Bitset: CustomDebugStringConvertible {
	// Diagnostic formatting allocates; packet operations above do not.
	@usableFromInline package var debugDescription: String {
		var result = "Bitset<\(wordCount)>("
		for i in 0..<wordCount {
			if i != 0 { result += " " }
			result += "[\(i * 64)] "
			for bit in 0..<64 {
				if bit != 0, bit % 8 == 0 { result += " " }
				result += storage[i] & (UInt64(1) << bit) == 0 ? "0" : "1"
			}
		}
		return result + ")"
	}
}
