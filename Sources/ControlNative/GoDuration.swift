// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: the time package's `ParseDuration` (Go 1.27).

/// Go's duration syntax: an optional sign and one or more decimal numbers,
/// each with an optional fraction and a unit (`ns`, `us`, `µs`, `μs`, `ms`,
/// `s`, `m`, `h`), such as `1.5s` or `1h30m`; `0` alone needs no unit.
/// Values are exact to the nanosecond within Go's 64-bit range.
enum GoDuration {
	static func parse(_ text: String) -> Duration? {
		var bytes = Array(text.utf8)[...]
		var negative = false
		if let sign = bytes.first, sign == UInt8(ascii: "-") || sign == UInt8(ascii: "+") {
			negative = sign == UInt8(ascii: "-")
			bytes = bytes.dropFirst()
		}
		if bytes.elementsEqual("0".utf8) { return .zero }
		guard !bytes.isEmpty else { return nil }
		var total: UInt64 = 0
		while !bytes.isEmpty {
			let whole = bytes.prefix(while: isDigit)
			bytes = bytes.dropFirst(whole.count)
			var fraction: ArraySlice<UInt8> = []
			if bytes.first == UInt8(ascii: ".") {
				bytes = bytes.dropFirst()
				fraction = bytes.prefix(while: isDigit)
				bytes = bytes.dropFirst(fraction.count)
			}
			guard !whole.isEmpty || !fraction.isEmpty else { return nil }
			let unitBytes = bytes.prefix { $0 != UInt8(ascii: ".") && !isDigit($0) }
			bytes = bytes.dropFirst(unitBytes.count)
			guard let unit = units[String(decoding: unitBytes, as: UTF8.self)],
				let wholeValue = decimal(whole), wholeValue <= limit / unit
			else { return nil }
			var value = wholeValue * unit
			// Go's leadingFraction keeps digits while they fit below 1<<63 and ignores the rest.
			var numerator: UInt64 = 0
			var scale: Double = 1
			for digit in fraction {
				guard numerator <= limit / 10 else { break }
				let next = numerator * 10 + UInt64(digit - UInt8(ascii: "0"))
				guard next <= limit else { break }
				numerator = next
				scale *= 10
			}
			if numerator > 0 {
				// The same float64 expression as Go, so rounding agrees.
				value += UInt64(Double(numerator) * (Double(unit) / scale))
				guard value <= limit else { return nil }
			}
			total += value
			guard total <= limit else { return nil }
		}
		// Go's range is that of Int64 nanoseconds, with one more on the negative side.
		guard negative || total < limit else { return nil }
		let nanoseconds = negative ? Int64(truncatingIfNeeded: 0 &- total) : Int64(total)
		return .nanoseconds(nanoseconds)
	}

	/// 1<<63, Go's bound on every intermediate value.
	private static let limit: UInt64 = 1 << 63

	private static let units: [String: UInt64] = [
		"ns": 1, "us": 1_000, "µs": 1_000, "μs": 1_000, "ms": 1_000_000,
		"s": 1_000_000_000, "m": 60_000_000_000, "h": 3_600_000_000_000,
	]

	private static func isDigit(_ byte: UInt8) -> Bool {
		byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
	}

	/// Go's leadingInt: nil beyond 1<<63.
	private static func decimal(_ digits: ArraySlice<UInt8>) -> UInt64? {
		var value: UInt64 = 0
		for digit in digits {
			guard value <= limit / 10 else { return nil }
			value = value * 10 + UInt64(digit - UInt8(ascii: "0"))
			guard value <= limit else { return nil }
		}
		return value
	}
}
