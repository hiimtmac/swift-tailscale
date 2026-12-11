// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Keys

/// Fixed fields are small owned values; arbitrary padding borrows one source buffer.
/// The claimed node key must be checked against authenticated peer state by the caller.
@usableFromInline
package struct Ping: ~Escapable {
	@usableFromInline
	package let transactionID: InlineArray<12, UInt8>
	@usableFromInline
	package let nodeKey: NodePublicKey
	@usableFromInline
	package let padding: Span<UInt8>

	@inlinable
	@_lifetime(copy padding)
	package init(
		transactionID: InlineArray<12, UInt8>,
		nodeKey: NodePublicKey,
		padding: Span<UInt8>
	) {
		self.transactionID = transactionID
		self.nodeKey = nodeKey
		self.padding = padding
	}

	@_lifetime(copy body)
	init(body: Span<UInt8>) throws(WireError) {
		guard body.count >= 12 else { throw .tooShort }
		transactionID = InlineArray { body[$0] }
		// Approved Go receive policy: legacy Pings can omit the node key. Partial
		// key-sized tails are padding, including nonzero bytes.
		if body.count >= 44 {
			nodeKey = NodePublicKey(bytes: InlineArray { body[12 + $0] })
			// Go v1.104.1 treats an all-zero claimed key as absent, so those
			// bytes remain padding. Normal Rust encoding below stays unchanged.
			padding =
				nodeKey == NodePublicKey(bytes: InlineArray(repeating: 0))
				? body.extracting(12...) : body.extracting(44...)
		} else {
			nodeKey = NodePublicKey(bytes: InlineArray(repeating: 0))
			padding = body.extracting(12...)
		}
	}

	// Type and version bytes, 12-byte transaction ID, 32-byte node key.
	/// Normal Rust encoding always includes all 32 node-key bytes, even if zero.
	package var encodedSize: Int { 46 + padding.count }

	package func write(to output: inout OutputSpan<UInt8>) throws(WireError) {
		try output.requireCapacity(encodedSize)
		output.append(MessageType.ping.rawValue)
		output.append(0)
		output.appendBytes(transactionID.span)
		output.appendBytes(nodeKey.bytes)
		output.appendBytes(padding)
	}
}
