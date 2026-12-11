// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import PlatformFoundation
import Testing

@Suite("Control canonical UTC timestamp validation")
struct ControlTimestampParsingTests {
	@Test("Pinned model suffix cases follow Go, including differing Rust whitespace tolerance")
	func referenceSuffixes() throws {
		let rows = ControlTimestampReferenceFixtures.records.split(separator: "\n")
		#expect(rows.count == 17)
		for row in rows {
			let fields = row.split(separator: "|", maxSplits: 2)
			try #require(fields.count == 3)
			let bytes = Array(fields[2].utf8)
			let accepted = (try? ControlJSON.decode(Node.self, from: bytes.span)) != nil
			#expect(accepted == (fields[0] == "true"), "\(row)")
		}
	}

	@Test("Calendar boundaries and 1–9 fractional digits match the retained Foundation parser")
	func canonical() throws {
		for year in [1, 4, 100, 400, 1582, 1900, 2000, 2026, 9999] {
			let y = String(repeating: "0", count: 4 - String(year).count) + String(year)
			for month in 1...12 {
				let m = month < 10 ? "0\(month)" : String(month)
				let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
				let last = month == 2 ? (leap ? 29 : 28) : ([4, 6, 9, 11].contains(month) ? 30 : 31)
				for day in [1, last] {
					let d = day < 10 ? "0\(day)" : String(day)
					for fraction in [""] + (1...9).map({ "." + String(repeating: "9", count: $0) }) {
						let text = "\(y)-\(m)-\(d)T23:59:59\(fraction)Z"
						_ = try Date.ISO8601FormatStyle(includingFractionalSeconds: !fraction.isEmpty).parse(
							text
						)
						#expect(try ControlTimestamp(text).text == text)
					}
				}
			}
		}
	}

	@Test("Malformed canonical suffixes and calendar overflow remain rejected")
	func malformed() {
		for text in [
			"2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-04-31T00:00:00Z",
			"2026-10-19T00:00:00.Z", "2026-10-19T00:00:00.xZ", "2026-10-19T00:00:00.1xZ",
			"2026-10-19T00:00:00.１Z", "2026-10-19T00:00:00Zx", "2026-10-19T24:00:00Z",
		] {
			#expect(throws: ControlJSONError.invalidJSON) { try ControlTimestamp(text) }
		}
	}
}
