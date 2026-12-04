// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

package struct ServiceProtocol: ControlScalar, Equatable, Sendable {
	package let rawValue: String

	package init(_ rawValue: String) {
		self.rawValue = rawValue
	}

	package static let tcp = Self("tcp")
	package static let udp = Self("udp")
	package static let peerAPI4 = Self("peerapi4")
	package static let peerAPI6 = Self("peerapi6")
	package static let peerAPIDNSProxy = Self("peerapi-dns-proxy")

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try Self(decoder.decode(String.self))
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encode(rawValue)
	}
}
