// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One through four owned SACK blocks. Fixed capacity avoids heap storage and
/// lets decoded values outlive the borrowed header without retaining a packet.
package struct TCPSelectiveAcknowledgment: Equatable, Sendable {
	private var blocks: InlineArray<4, TCPAcknowledgmentBlock>
	private let occupied: UInt8
	package var count: Int { Int(occupied) }

	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count == 10 || bytes.count == 18 || bytes.count == 26 || bytes.count == 34)
		occupied = UInt8((bytes.count - 2) / 8)
		blocks = InlineArray(repeating: TCPAcknowledgmentBlock(leftEdge: 0, rightEdge: 0))
		for index in 0..<count {
			let offset = 2 + index * 8
			blocks[index] = TCPAcknowledgmentBlock(
				leftEdge: bytes.bytes.load(fromByteOffset: offset, as: UInt32.self).bigEndian,
				rightEdge: bytes.bytes.load(fromByteOffset: offset + 4, as: UInt32.self).bigEndian
			)
		}
	}

	/// Up to four blocks, for building segments in consumers' tests.
	package init(_ values: [TCPAcknowledgmentBlock]) {
		precondition(values.count <= 4)
		var blocks = InlineArray<4, TCPAcknowledgmentBlock>(
			repeating: TCPAcknowledgmentBlock(leftEdge: 0, rightEdge: 0)
		)
		for index in values.indices { blocks[index] = values[index] }
		self.init(blocks: blocks, occupied: UInt8(values.count))
	}

	/// No blocks: a SACK-bearing marker for consumers' tests.
	package static let empty = Self(
		blocks: InlineArray(repeating: TCPAcknowledgmentBlock(leftEdge: 0, rightEdge: 0)),
		occupied: 0
	)

	private init(
		blocks: InlineArray<4, TCPAcknowledgmentBlock>,
		occupied: UInt8
	) {
		self.blocks = blocks
		self.occupied = occupied
	}

	package subscript(index: Int) -> TCPAcknowledgmentBlock {
		precondition(index >= 0 && index < count)
		return blocks[index]
	}

	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		guard lhs.count == rhs.count else { return false }
		for index in 0..<lhs.count where lhs[index] != rhs[index] { return false }
		return true
	}
}
