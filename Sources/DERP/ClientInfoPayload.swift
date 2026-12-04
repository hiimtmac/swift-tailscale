// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

/// Ordinary client capabilities, with Go's spellings and omissions.
package struct ClientInfoPayload: JSONEncodable, Sendable {
	package init() {}

	package func encode() throws(HandshakeError) -> [UInt8] {
		do {
			let bytes: GrowableEncodingBytes = try NewJSONEncoder().encode(self)
			let span = bytes.span
			return Array(capacity: span.count) { output in
				for index in span.indices { output.append(span[index]) }
			}
		} catch {
			throw .invalidJSON
		}
	}

	package func encode(to encoder: inout JSONDirectEncoder) throws(CodingError.Encoding) {
		try encoder.encodeDictionary { object throws(CodingError.Encoding) in
			try object.encode(key: "CanAckPings", value: false)
			try object.encode(key: "version", value: 2)
		}
	}
}
