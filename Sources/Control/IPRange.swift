// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
package import Serialization
package import SerializationJSON

package enum IPRange: ControlValue, Sendable, Equatable {
	case wildcard
	case prefix(IPPrefixText)
	case scopedAddress(IPAddressText)
	case range(IPAddressText, IPAddressText)
	/// Text Go's filter parser rejects. Go skips such an entry and keeps the
	/// rest of the rule (wgengine/filter/tailcfg.go MatchesFromFilterRules), so
	/// it matches nothing here, rather than failing the whole MapResponse.
	case invalid(String)

	package init(_ text: String) throws(ControlJSONError) {
		if text == "*" {
			self = .wildcard
			return
		}
		if text.contains("%") {
			// Go's filter parser retains wire text but builds zone-free network sets.
			// Prefix text still forbids scopes; only address/range forms accept them.
			guard !text.contains("/") else { throw .invalidJSON }
			if text.utf8.filter({ $0 == 45 }).count == 1, let separator = text.firstIndex(of: "-") {
				let first = try IPAddressText(String(text[..<separator]))
				let last = try IPAddressText(String(text[text.index(after: separator)...]))
				guard first.isIPv4 == last.isIPv4, first.number <= last.number else { throw .invalidJSON }
				self = .range(first, last)
			} else {
				self = try .scopedAddress(IPAddressText(text))
			}
			return
		}
		if let separator = text.firstIndex(of: "-") {
			let first = try IPAddressText(String(text[..<separator]))
			let last = try IPAddressText(String(text[text.index(after: separator)...]))
			guard first.isIPv4 == last.isIPv4 else { throw .invalidJSON }
			self = .range(first, last)
		} else if text.contains("/") {
			self = try .prefix(IPPrefixText(text).truncated)
		} else {
			let ip = try IPAddressText(text)
			self = .prefix(IPPrefixText(ip: ip, length: UInt8(ip.bitCount)))
		}
	}

	package var text: String {
		switch self {
		case .wildcard: "*"
		case .scopedAddress(let ip): ip.text
		case .prefix(let prefix):
			Int(prefix.length) == prefix.ip.bitCount ? prefix.ip.text : prefix.text
		case .range(let first, let last): "\(first.text)-\(last.text)"
		case .invalid(let text): text
		}
	}

	package func contains(_ ip: IPAddressText) -> Bool {
		switch self {
		case .wildcard: ip.zone.isEmpty
		case .scopedAddress(let address):
			ip.zone.isEmpty && address.isIPv4 == ip.isIPv4 && address.number == ip.number
		case .prefix(let prefix): ip.zone.isEmpty && prefix.prefix.contains(ip.address)
		case .range(let first, let last):
			ip.zone.isEmpty && first.isIPv4 == ip.isIPv4 && first.number <= ip.number
				&& ip.number <= last.number
		case .invalid: false
		}
	}

	package var prefixes: [IPPrefixText] {
		switch self {
		case .wildcard:
			return [
				IPPrefixText(ip: IPAddressText(number: 0, isIPv4: true), length: 0),
				IPPrefixText(ip: IPAddressText(number: 0, isIPv4: false), length: 0),
			]
		case .prefix(let prefix): return [prefix]
		case .invalid: return []
		case .scopedAddress(let ip):
			return [IPPrefixText(ip: IPAddressText(number: ip.number, isIPv4: false), length: 128)]
		case .range(let first, let last):
			guard first.number <= last.number else { return [] }
			var result: [IPPrefixText] = []
			var value = first.number
			while value <= last.number {
				let remaining = last.number - value
				// floor(log2(remaining + 1)): the largest block that still ends at or before `last`.
				let available = remaining == UInt128.max ? 128 : 127 - (remaining + 1).leadingZeroBitCount
				let bits = min(first.bitCount, value.trailingZeroBitCount, available)
				result.append(
					IPPrefixText(
						ip: IPAddressText(number: value, isIPv4: first.isIPv4),
						length: UInt8(first.bitCount - bits)
					)
				)
				if bits == 128 { break }
				let next = value.addingReportingOverflow(UInt128(1) << bits)
				if next.overflow { break }
				value = next.partialValue
			}
			return result
		}
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		let text = try decoder.deserialize(String.self)
		do { return try Self(text) } catch { return .invalid(text) }
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(text)
	}
}
