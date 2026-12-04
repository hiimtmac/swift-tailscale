// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

package enum SrcIP: ControlValue, Sendable, Equatable {
	case ipRange(IPRange)
	case nodeCap(String)

	package init(_ text: String) throws(ControlJSONError) {
		if text.hasPrefix("cap:") {
			self = .nodeCap(String(text.dropFirst(4)))
		} else {
			self = try .ipRange(IPRange(text))
		}
	}

	package var text: String {
		switch self {
		case .ipRange(let range): range.text
		case .nodeCap(let cap): "cap:" + cap
		}
	}

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		let text = try decoder.decode(String.self)
		if text.hasPrefix("cap:") { return .nodeCap(String(text.dropFirst(4))) }
		// As IPRange: an entry Go's filter parser skips matches nothing.
		do { return try .ipRange(IPRange(text)) } catch { return .ipRange(.invalid(text)) }
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encode(text)
	}
}
