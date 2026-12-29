// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Serialization
package import SerializationJSON
import PlatformFoundation

/// RFC 3339 time text. Preserve nanoseconds without rounding them through Date's Double.
package struct ControlTimestamp: ControlScalar, Sendable, Equatable {
	package let text: String
	package static let zero = Self(validated: "0001-01-01T00:00:00Z")
	/// Go's logout expiry, `time.Unix(123, 0)`: far enough in the past to expire a key.
	package static let logoutExpiry = Self(validated: "1970-01-01T00:02:03Z")
	package static var now: Self { Self(validated: Date.ISO8601FormatStyle().format(Date())) }

	private init(validated text: String) {
		self.text = text
	}

	package init(_ text: String) throws(ControlJSONError) {
		// Foundation's ISO8601 parser normalizes overflowing date/time components.
		// Go rejects them. Check the RFC3339 calendar fields before asking Foundation
		// to validate the fraction and time-zone syntax.
		let utf8 = ContiguousUTF8(text)
		let bytes = utf8.utf8Span.span
		// YYYY-MM-DDTHH:MM:SS: '-' (45) at 4 and 7, 'T' (84) at 10, ':' (58) at 13 and 16.
		guard bytes.count >= 20, bytes[4] == 45, bytes[7] == 45, bytes[10] == 84,
			bytes[13] == 58, bytes[16] == 58,
			let year = ControlTimestamp.controlTimestampDecimal(bytes.extracting(0..<4)),
			let month = ControlTimestamp.controlTimestampDecimal(bytes.extracting(5..<7)),
			let day = ControlTimestamp.controlTimestampDecimal(bytes.extracting(8..<10)),
			let hour = ControlTimestamp.controlTimestampDecimal(bytes.extracting(11..<13)),
			let minute = ControlTimestamp.controlTimestampDecimal(bytes.extracting(14..<16)),
			let second = ControlTimestamp.controlTimestampDecimal(bytes.extracting(17..<19)),
			(1...12).contains(month), hour < 24, minute < 60, second < 60
		else { throw .invalidJSON }
		let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
		let days = month == 2 ? (leap ? 29 : 28) : ([4, 6, 9, 11].contains(month) ? 30 : 31)
		guard (1...days).contains(day) else { throw .invalidJSON }
		// Foundation accepts a parsed prefix followed by junk. Go requires the
		// RFC3339 suffix to consume the whole string; validate that boundary first.
		var suffix = 19
		// 46 '.' or 44 ',' starts a fraction; 90 'Z' or a 43 '+'/45 '-' offset follows.
		if bytes[suffix] == 46 || bytes[suffix] == 44 {
			suffix += 1
			let start = suffix
			while suffix < bytes.count, bytes[suffix] >= 48, bytes[suffix] <= 57 { suffix += 1 }
			guard suffix > start, suffix < bytes.count else { throw .invalidJSON }
		}
		if bytes[suffix] == 90 {
			guard suffix + 1 == bytes.count else { throw .invalidJSON }
		} else {
			guard bytes[suffix] == 43 || bytes[suffix] == 45,
				suffix + 6 == bytes.count, bytes[suffix + 3] == 58,
				ControlTimestamp.controlTimestampDecimal(bytes.extracting((suffix + 1)..<(suffix + 3))) != nil,
				ControlTimestamp.controlTimestampDecimal(bytes.extracting((suffix + 4)..<(suffix + 6))) != nil
			else { throw .invalidJSON }
		}
		// The calendar and complete suffix are checked. Canonical UTC text needs
		// no second parse; retain Foundation for the other accepted spellings.
		if year > 0, bytes[bytes.count - 1] == 90,
			bytes.count == 20 || ((22...30).contains(bytes.count) && bytes[19] == 46)
		{
			self.init(validated: text)
			return
		}
		do {
			_ = try Date.ISO8601FormatStyle(includingFractionalSeconds: text.contains(".")).parse(text)
			self.init(validated: text)
		} catch {
			throw .invalidJSON
		}
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		if try decoder.deserializeNil() { return .zero }
		do { return try Self(decoder.deserialize(String.self)) } catch {
			throw .dataCorrupted()
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(text)
	}
}

extension ControlTimestamp {
	private static func controlTimestampDecimal(_ bytes: Span<UInt8>) -> Int? {
		var value = 0
		#if APPLE_26_SUBSTITUTES
			for index in bytes.indices {
				let byte = bytes[index]
				guard byte >= 48, byte <= 57 else { return nil }
				value = value * 10 + Int(byte - 48)
			}
		#else
			for byte in bytes {
				guard byte >= 48, byte <= 57 else { return nil }
				value = value * 10 + Int(byte - 48)
			}
		#endif
		return value
	}
}
