// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

/// Ordinary client capabilities, with Go's spellings and omissions.
package struct ClientInfoPayload: JSONSerializable, Sendable {
	package init() {}

	package func encode() throws(HandshakeError) -> [UInt8] {
		do {
			let bytes: GrowableSerializationBytes = try JSONSerializer().serialize(self)
			let span = bytes.span
			return Array(capacity: span.count) { output in
				for index in span.indices { output.append(span[index]) }
			}
		} catch {
			throw .invalidJSON
		}
	}

	package func serialize(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
	) throws(SerializationError) {
		try encoder.serializeDictionary { object throws(SerializationError) in
			try object.serialize(key: "CanAckPings", value: false)
			try object.serialize(key: "version", value: 2)
		}
	}
}
