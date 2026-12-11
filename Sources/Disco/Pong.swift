// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Echoes a Ping transaction and reports the observed source IP/port.
@usableFromInline
package struct Pong: Sendable {
	// Type and version bytes, 12-byte transaction ID, 18-byte endpoint.
	package static let encodedSize = 32
	@usableFromInline
	package let transactionID: InlineArray<12, UInt8>
	@usableFromInline
	package let source: Endpoint

	@inlinable
	package init(
		transactionID: InlineArray<12, UInt8>,
		source: Endpoint
	) {
		self.transactionID = transactionID
		self.source = source
	}

	init(body: Span<UInt8>) throws(WireError) {
		guard body.count >= 30 else { throw .tooShort }
		transactionID = InlineArray { body[$0] }
		source = Endpoint(validated: body.extracting(12..<30))
	}

	package func write(to output: inout OutputSpan<UInt8>) throws(WireError) {
		try output.requireCapacity(Self.encodedSize)
		output.append(MessageType.pong.rawValue)
		output.append(0)
		output.appendBytes(transactionID.span)
		source.append(to: &output)
	}
}
