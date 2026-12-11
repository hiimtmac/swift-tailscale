// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Canonical binary prefix of a 16-bit port, analogous to an IP prefix.
struct PortPrefix: Equatable, Sendable {
	let start: UInt16
	let length: UInt8

	init(
		port: UInt16,
		length: UInt8
	) {
		precondition(length <= 16)
		self.length = length
		start = port & (UInt16.max << (16 - length))
	}

	var end: UInt16 { start | (UInt16.max >> length) }
	var range: PortRange { PortRange(first: start, last: end) }
}

/// Owned iterator: two endpoints, no heap allocation or borrowed lifetime.
struct PortPrefixes: Sequence, IteratorProtocol {
	private var start: UInt16
	private var end: UInt16

	init(_ ports: PortRange) {
		start = ports.first
		end = ports.last
	}

	mutating func next() -> PortPrefix? {
		guard start <= end else { return nil }
		if start == end {
			let result = PortPrefix(port: start, length: 16)
			start = 1
			end = 0
			return result
		}
		// Exact inclusive bounds, as in Go and MapFilter. tailscale-rs (v0.7.1)
		// saturates the span at 65,535, so `0...65534` and `1...65535` also granted every port.
		let range = Int(end) - Int(start) + 1
		if range == 65536 {
			start = 1
			end = 0
			return PortPrefix(port: 0, length: 0)
		}
		// floor(log2(range)): the largest power-of-two block that fits.
		let rangeBits = Int.bitWidth - range.leadingZeroBitCount - 1
		let length = 16 - Swift::min(rangeBits, start.trailingZeroBitCount)
		let result = PortPrefix(port: start, length: UInt8(length))
		let next = Swift::min(Int(result.end) + 1, 65535)
		start = UInt16(next)
		if start == .max { end = 0 }
		return result
	}
}
