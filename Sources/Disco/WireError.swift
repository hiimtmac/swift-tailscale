// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package enum WireError: Error, Equatable {
	case tooShort
	case wrongMagic
	case wrongMessageType
	case invalidEndpointLength
	case insufficientCapacity(required: Int, available: Int)
	case sizeOverflow
}

extension OutputSpan where Element == UInt8 {
	// Forced inline: the message writers call this per field, and an out-of-line
	// copy loop costs more than the copy (disco.header.write64).
	@inline(always)
	mutating func appendBytes(_ bytes: Span<UInt8>) {
		for index in bytes.indices { append(bytes[index]) }
	}

	func requireCapacity(_ size: Int) throws(WireError) {
		guard freeCapacity >= size else {
			throw .insufficientCapacity(required: size, available: freeCapacity)
		}
	}
}
