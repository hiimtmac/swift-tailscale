// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

extension ControlTimestamp {
	/// The instant as time since the Unix epoch, or nil for Go's zero `time.Time`,
	/// which marks a key that never expires. A fraction keeps nine digits, as
	/// Go's RFC 3339 parser does; an offset converts the instant to UTC.
	package var unixTime: Duration? {
		let utf8 = ContiguousUTF8(text)
		let bytes = utf8.utf8Span.span
		// `init(_:)` validated the layout: YYYY-MM-DDTHH:MM:SS, a fraction, then Z or ±HH:MM.
		guard bytes.count >= 20 else { return nil }
		func number(_ range: Range<Int>) -> Int64 {
			var value: Int64 = 0
			for index in range { value = value * 10 + Int64(bytes[index] &- 48) }
			return value
		}
		let days = Self.daysSinceUnixEpoch(
			year: number(0..<4),
			month: number(5..<7),
			day: number(8..<10)
		)
		var seconds = days * 86_400 + number(11..<13) * 3_600 + number(14..<16) * 60 + number(17..<19)
		var nanoseconds: Int64 = 0
		var index = 19
		if bytes[index] == 46 || bytes[index] == 44 {
			index += 1
			var digits = 0
			while index < bytes.count, bytes[index] >= 48, bytes[index] <= 57 {
				if digits < 9 {
					nanoseconds = nanoseconds * 10 + Int64(bytes[index] &- 48)
					digits += 1
				}
				index += 1
			}
			while digits < 9 {
				nanoseconds *= 10
				digits += 1
			}
		}
		if index + 6 == bytes.count, bytes[index] == 43 || bytes[index] == 45 {
			let offset = number((index + 1)..<(index + 3)) * 3_600 + number((index + 4)..<(index + 6)) * 60
			seconds += bytes[index] == 43 ? -offset : offset
		}
		// Go's zero time is 0001-01-01T00:00:00Z in any spelling of that instant.
		guard seconds != Self.zeroUnixSeconds || nanoseconds != 0 else { return nil }
		return .seconds(seconds) + .nanoseconds(nanoseconds)
	}

	/// 0001-01-01T00:00:00Z, Go's zero `time.Time`, in Unix seconds.
	private static let zeroUnixSeconds: Int64 = -62_135_596_800

	/// Days from 1970-01-01 in the proleptic Gregorian calendar (Hinnant's
	/// `days_from_civil`), valid for every four-digit year.
	private static func daysSinceUnixEpoch(year: Int64, month: Int64, day: Int64) -> Int64 {
		let shifted = month <= 2 ? year - 1 : year
		let era = (shifted >= 0 ? shifted : shifted - 399) / 400
		let yearOfEra = shifted - era * 400
		let dayOfYear = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1
		let dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear
		return era * 146_097 + dayOfEra - 719_468
	}
}
