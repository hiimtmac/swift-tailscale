// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned IPv6 base-header fields. Extension headers are supplied as raw payload.
@usableFromInline
package struct IPv6Header: Sendable {
	@usableFromInline
	package var source: InlineArray<16, UInt8>
	@usableFromInline
	package var destination: InlineArray<16, UInt8>
	@usableFromInline
	package var hopLimit: UInt8
	@usableFromInline
	package var trafficClass: UInt8 = 0
	@usableFromInline
	package var flowLabel: UInt32 = 0

	@inlinable
	package init(
		source: InlineArray<16, UInt8>,
		destination: InlineArray<16, UInt8>,
		hopLimit: UInt8 = 64
	) {
		self.source = source
		self.destination = destination
		self.hopLimit = hopLimit
	}

	func write(
		payloadLength: Int,
		nextHeader: UInt8,
		to output: inout OutputSpan<UInt8>
	) {
		// RFC 8200: version 6 (4 bits), traffic class (8 bits), flow label (20 bits).
		output.appendNetwork(0x6000_0000 | UInt32(trafficClass) << 20 | flowLabel)
		output.appendNetwork(UInt16(payloadLength))
		output.append(nextHeader)
		output.append(hopLimit)
		output.appendBytes(source.span)
		output.appendBytes(destination.span)
	}
}
